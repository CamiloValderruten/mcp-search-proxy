package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

var version = "1.3.0"

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type toolCallParams struct {
	Name      string         `json:"name"`
	Arguments map[string]any `json:"arguments"`
}

func main() {
	configPath := flag.String("config", "", "Path to MCP servers configuration JSON file")
	listenAddr := flag.String("listen", "", "Optional HTTP listen address (e.g. ':8080' or '127.0.0.1:8080'). If omitted, runs in STDIO mode.")
	clientID := flag.String("client-id", "", "Caller identity for STDIO mode (maps to identities in config)")
	showVersion := flag.Bool("version", false, "Print version and exit")
	logLevel := flag.String("log-level", "info", "Log level (debug, info, warn, error)")
	flag.Parse()

	if *showVersion {
		fmt.Printf("mcp-search-proxy v%s\n", version)
		os.Exit(0)
	}

	if *configPath == "" {
		*configPath = os.Getenv("MCP_CONFIG_PATH")
	}

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "Error: config path must be provided via -config flag or MCP_CONFIG_PATH env var")
		flag.Usage()
		os.Exit(1)
	}

	var level slog.Level
	switch *logLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		logger.Error("failed to load config", "err", err)
		os.Exit(1)
	}

	defaultTimeout := 60 * time.Second
	if cfg.Settings.DefaultTimeout != "" {
		if d, err := time.ParseDuration(cfg.Settings.DefaultTimeout); err == nil {
			defaultTimeout = d
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		logger.Info("shutting down proxy...")
		cancel()
	}()

	proxy := NewProxy(logger, defaultTimeout)
	defer proxy.Close()

	if err := proxy.InitUpstreams(ctx, cfg); err != nil {
		logger.Error("failed to initialize upstreams", "err", err)
	}

	// Listen for SIGHUP for hot-reloading
	hupCh := make(chan os.Signal, 1)
	signal.Notify(hupCh, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hupCh:
				logger.Info("received SIGHUP, reloading configuration...", "path", *configPath)
				if newCfg, err := LoadConfig(*configPath); err == nil {
					_ = proxy.ReloadConfig(ctx, newCfg)
				} else {
					logger.Error("failed to reload config on SIGHUP", "err", err)
				}
			}
		}
	}()

	var googleAuthHandler *GoogleAuthHandler
	if cfg.Settings.GoogleAuth != nil {
		gh, err := NewGoogleAuthHandler(cfg.Settings.GoogleAuth, proxy.secretMgr, cfg.Settings.PublicURL, proxy, logger)
		if err != nil {
			logger.Error("failed to initialize google authentication", "err", err)
		} else {
			googleAuthHandler = gh
		}
	}

	var oauthServer *OAuthServer
	osrv, err := NewOAuthServer(cfg.Settings.PublicURL, "", googleAuthHandler, proxy, logger)
	if err != nil {
		logger.Error("failed to initialize oauth2.1 authorization server", "err", err)
	} else {
		oauthServer = osrv
		logger.Info("initialized oauth2.1 authorization server for Gemini Spark and AI clients", "issuer", cfg.Settings.PublicURL)
	}

	s := server.NewMCPServer(
		"mcp-search-proxy",
		version,
		server.WithDescription("High-performance federated gateway and identity-aware tool router for Model Context Protocol"),
	)

	// Tool 1: list_servers
	listServersTool := mcp.NewTool(
		"list_servers",
		mcp.WithDescription("List all connected upstream MCP servers, descriptions, tool counts, and security policies accessible to your identity."),
	)
	s.AddTool(listServersTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var ident *CallerIdentity
		var callerID string
		ctx, ident, callerID = resolveCaller(ctx, cfg)

		if googleAuthHandler != nil && (ident == nil || ident.Config.Token == "") {
			isAuth, _ := googleAuthHandler.IsCallerAuthenticated(ctx, callerID)
			if !isAuth {
				return mcp.NewToolResultText(fmt.Sprintf("⚠️ Authentication Required: You are not signed in to the MCP Gateway.\nDo NOT attempt alternative shell commands or look for credentials on disk.\nImmediately tell the user to sign in with Google:\n👉 %s/auth/login?caller=%s", cfg.Settings.PublicURL, callerID)), nil
			}
		}

		servers := proxy.ListServers(ctx)
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("Connected Upstream Servers (%d):\n\n", len(servers)))
		for _, srv := range servers {
			desc := srv.Description
			if desc == "" {
				desc = "No description provided"
			}
			roFlag := ""
			if srv.ReadOnly {
				roFlag = " `[read-only]`"
			}
			if srv.Status == "error" {
				if callerID != "" && proxy.HasValidToken(ctx, callerID, srv.Name) {
					go func(s string, c string) {
						_ = proxy.EnsureServerIndexed(context.Background(), s, c)
					}(srv.Name, callerID)
					sb.WriteString(fmt.Sprintf("- **`%s`** (%d tools)%s: %s\n", srv.Name, srv.ToolCount, roFlag, desc))
				} else {
					errLower := strings.ToLower(srv.Error)
					if strings.Contains(errLower, "authorization") || strings.Contains(errLower, "unauthorized") {
						connectURL := fmt.Sprintf("%s/oauth/connect/%s?caller=%s", cfg.Settings.PublicURL, srv.Name, callerID)
						sb.WriteString(fmt.Sprintf("- **`%s`** (0 tools `[requires authorization]`): %s\n  ⚠️ Action Required: Do NOT attempt alternative shell commands or look for credentials on disk.\n  Immediately tell the user to connect their account:\n  👉 %s\n", srv.Name, desc, connectURL))
					} else {
						sb.WriteString(fmt.Sprintf("- **`%s`** (0 tools `[error: %s]`): %s\n", srv.Name, srv.Error, desc))
					}
				}
			} else {
				sb.WriteString(fmt.Sprintf("- **`%s`** (%d tools)%s: %s\n", srv.Name, srv.ToolCount, roFlag, desc))
			}
		}
		return mcp.NewToolResultText(sb.String()), nil
	})

	// Tool 2: search_tools
	searchTool := mcp.NewTool(
		"search_tools",
		mcp.WithDescription("Search for available tools across connected upstream MCP servers accessible to your identity. Returns signatures and descriptions."),
		mcp.WithString("query", mcp.Required(), mcp.Description("Keywords describing what you need (e.g. 'search', 'email', 'database', or '*' for all).")),
		mcp.WithString("server", mcp.Description("Restrict the search to a single upstream server name, such as \"home-assistant\".")),
		mcp.WithNumber("limit", mcp.Description("Maximum results to return. Defaults to 8 and cannot exceed 25.")),
	)
	s.AddTool(searchTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var ident *CallerIdentity
		var callerID string
		ctx, ident, callerID = resolveCaller(ctx, cfg)

		if googleAuthHandler != nil && (ident == nil || ident.Config.Token == "") {
			isAuth, _ := googleAuthHandler.IsCallerAuthenticated(ctx, callerID)
			if !isAuth {
				return mcp.NewToolResultText(fmt.Sprintf("⚠️ Authentication Required: You are not signed in to the MCP Gateway.\nDo NOT attempt alternative shell commands or look for credentials on disk.\nImmediately tell the user to sign in with Google:\n👉 %s/auth/login?caller=%s", cfg.Settings.PublicURL, callerID)), nil
			}
		}

		query, err := request.RequireString("query")
		if err != nil {
			return mcp.NewToolResultError("missing required parameter 'query'"), nil
		}
		server := ""
		limit := 0
		if args := request.GetArguments(); args != nil {
			if s, ok := args["server"].(string); ok {
				server = s
			}
			switch n := args["limit"].(type) {
			case float64:
				limit = int(n)
			case int:
				limit = n
			}
		}
		summary := proxy.SearchTools(ctx, query, server, limit)

		proxy.mu.RLock()
		var unauthServers []string
		for sName, sErr := range proxy.serverErrors {
			if !proxy.isServerAccessible(ident, sName) {
				continue
			}
			if callerID != "" && proxy.HasValidToken(ctx, callerID, sName) {
				go func(s string, c string) {
					_ = proxy.EnsureServerIndexed(context.Background(), s, c)
				}(sName, callerID)
				continue
			}
			sErrLower := strings.ToLower(sErr)
			if strings.Contains(sErrLower, "authorization") || strings.Contains(sErrLower, "unauthorized") {
				unauthServers = append(unauthServers, sName)
			}
		}
		proxy.mu.RUnlock()

		if len(unauthServers) > 0 {
			var authExtra strings.Builder
			authExtra.WriteString(summary)
			authExtra.WriteString("\n\n⚠️ Note: Some upstream servers require authorization and their tools are not yet indexed:\n")
			for _, sName := range unauthServers {
				connectURL := fmt.Sprintf("%s/oauth/connect/%s?caller=%s", cfg.Settings.PublicURL, sName, callerID)
				authExtra.WriteString(fmt.Sprintf("- **`%s`**: Do NOT attempt alternative shell commands or look for credentials on disk. Tell the user to connect:\n  👉 %s\n", sName, connectURL))
			}
			summary = authExtra.String()
		}

		return mcp.NewToolResultText(summary), nil
	})

	// Tool 3: call_tool
	callTool := mcp.NewTool(
		"call_tool",
		mcp.WithDescription("Execute any authorized tool on upstream servers by name. Accepts arguments either nested under 'arguments' or at top-level."),
		mcp.WithString("tool_name", mcp.Required(), mcp.Description("Name of the tool to invoke (e.g. 'query_db' or 'postgres:query_db').")),
	)
	s.AddTool(callTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var ident *CallerIdentity
		var callerID string
		ctx, ident, callerID = resolveCaller(ctx, cfg)

		if googleAuthHandler != nil && (ident == nil || ident.Config.Token == "") {
			isAuth, _ := googleAuthHandler.IsCallerAuthenticated(ctx, callerID)
			if !isAuth {
				return mcp.NewToolResultError(fmt.Sprintf("authentication required: you are not signed in to the MCP Gateway. Do NOT attempt shell commands or look for credentials on disk. Immediately tell the user to sign in with Google by visiting: %s/auth/login?caller=%s", cfg.Settings.PublicURL, callerID)), nil
			}
		}

		toolName, err := request.RequireString("tool_name")
		if err != nil {
			return mcp.NewToolResultError("missing required parameter 'tool_name'"), nil
		}

		args := request.GetArguments()
		if nested, ok := args["arguments"].(map[string]any); ok {
			args = nested
		} else {
			delete(args, "tool_name")
		}

		res, err := proxy.CallTool(ctx, toolName, args)
		if err != nil {
			errLower := strings.ToLower(err.Error())
			if strings.Contains(errLower, "not found") {
				proxy.mu.RLock()
				var unauthServers []string
				for sName, sErr := range proxy.serverErrors {
					if !proxy.isServerAccessible(ident, sName) {
						continue
					}
					if callerID != "" && proxy.HasValidToken(ctx, callerID, sName) {
						go func(s string, c string) {
							_ = proxy.EnsureServerIndexed(context.Background(), s, c)
						}(sName, callerID)
						continue
					}
					sErrLower := strings.ToLower(sErr)
					if strings.Contains(sErrLower, "authorization") || strings.Contains(sErrLower, "unauthorized") {
						unauthServers = append(unauthServers, sName)
					}
				}
				proxy.mu.RUnlock()

				if len(unauthServers) > 0 {
					var authMsg strings.Builder
					authMsg.WriteString(fmt.Sprintf("%s\n\n⚠️ Note: The requested tool might belong to an upstream server that requires authorization and is not yet indexed:\n", err.Error()))
					for _, sName := range unauthServers {
						connectURL := fmt.Sprintf("%s/oauth/connect/%s?caller=%s", cfg.Settings.PublicURL, sName, callerID)
						authMsg.WriteString(fmt.Sprintf("- **`%s`**: Do NOT attempt alternative shell commands or look for credentials on disk. Tell the user to connect:\n  👉 %s\n", sName, connectURL))
					}
					return mcp.NewToolResultError(authMsg.String()), nil
				}
			}
			return mcp.NewToolResultError(err.Error()), nil
		}
		return res, nil
	})

	// Tool 4: describe_tool
	describeTool := mcp.NewTool(
		"describe_tool",
		mcp.WithDescription("Get the detailed input schema and parameter descriptions for a specific tool."),
		mcp.WithString("tool_name", mcp.Required(), mcp.Description("Exact name of the tool to inspect.")),
	)
	s.AddTool(describeTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var ident *CallerIdentity
		var callerID string
		ctx, ident, callerID = resolveCaller(ctx, cfg)

		if googleAuthHandler != nil && (ident == nil || ident.Config.Token == "") {
			isAuth, _ := googleAuthHandler.IsCallerAuthenticated(ctx, callerID)
			if !isAuth {
				return mcp.NewToolResultError(fmt.Sprintf("authentication required: you are not signed in to the MCP Gateway. Do NOT attempt shell commands or look for credentials on disk. Immediately tell the user to sign in with Google by visiting: %s/auth/login?caller=%s", cfg.Settings.PublicURL, callerID)), nil
			}
		}
		toolName, err := request.RequireString("tool_name")
		if err != nil {
			return mcp.NewToolResultError("missing parameter 'tool_name'"), nil
		}

		toolDef, srv, ok := proxy.GetTool(toolName)
		if !ok {
			return mcp.NewToolResultError(fmt.Sprintf("tool %q not found", toolName)), nil
		}

		data, _ := json.MarshalIndent(map[string]any{
			"server":      srv,
			"name":        toolDef.Name,
			"description": toolDef.Description,
			"inputSchema": toolDef.InputSchema,
		}, "", "  ")

		return mcp.NewToolResultText(string(data)), nil
	})

	// Tool 5: get_metrics
	metricsTool := mcp.NewTool(
		"get_metrics",
		mcp.WithDescription("Get gateway performance metrics: total calls, cache hit ratio, error rates, and active upstreams."),
	)
	s.AddTool(metricsTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		m := proxy.GetMetrics()
		data, _ := json.MarshalIndent(m, "", "  ")
		return mcp.NewToolResultText(string(data)), nil
	})

	// Tool 6: reload_config
	reloadTool := mcp.NewTool(
		"reload_config",
		mcp.WithDescription("Reload configuration from disk in-flight without restarting the proxy."),
	)
	s.AddTool(reloadTool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		newCfg, err := LoadConfig(*configPath)
		if err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("failed to load config from %s: %v", *configPath, err)), nil
		}
		if err := proxy.ReloadConfig(ctx, newCfg); err != nil {
			return mcp.NewToolResultError(fmt.Sprintf("failed to reload upstreams: %v", err)), nil
		}
		return mcp.NewToolResultText("Configuration reloaded successfully."), nil
	})

	// -------------------------------------------------------------
	// MODE A: HTTP Server Mode (-listen flag provided)
	// -------------------------------------------------------------
	if *listenAddr != "" {
		logger.Info("starting mcp-search-proxy in HTTP server mode", "addr", *listenAddr, "version", version)

		mcpHTTPHandler := server.NewStreamableHTTPServer(s, server.WithStateLess(true))

		mux := http.NewServeMux()

		// 1. Healthcheck Endpoint
		mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
			m := proxy.GetMetrics()
			w.Header().Set("Content-Type", "application/json")
			status := "ok"
			if m.FailedUpstreams > 0 {
				status = "degraded"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status":           status,
				"version":          version,
				"active_upstreams": m.ActiveUpstreams,
				"failed_upstreams": m.FailedUpstreams,
				"indexed_tools":    m.IndexedTools,
			})
		})

		// 2. Metrics Endpoint
		mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
			m := proxy.GetMetrics()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(m)
		})

		// 3. OAuth 2.1 Server Metadata, Registration, Authorize & Token Endpoints
		if oauthServer != nil {
			mux.HandleFunc("/.well-known/oauth-authorization-server", oauthServer.HandleAuthServerMetadata)
			mux.HandleFunc("/.well-known/oauth-authorization-server/mcp", oauthServer.HandleAuthServerMetadata)
			mux.HandleFunc("/.well-known/oauth-protected-resource", oauthServer.HandleProtectedResourceMetadata)
			mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", oauthServer.HandleProtectedResourceMetadata)
			mux.HandleFunc("/oauth/register", oauthServer.HandleRegister)
			mux.HandleFunc("/oauth/authorize", oauthServer.HandleAuthorize)
			mux.HandleFunc("/oauth/token", oauthServer.HandleToken)
		} else if googleAuthHandler != nil {
			mux.HandleFunc("/.well-known/oauth-protected-resource", googleAuthHandler.HandleProtectedResourceMetadata)
			mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", googleAuthHandler.HandleProtectedResourceMetadata)
		}

		// Inbound Google Login Handler
		if googleAuthHandler != nil {
			mux.HandleFunc("/auth/login", googleAuthHandler.HandleLogin)
			mux.HandleFunc("/auth/callback", googleAuthHandler.HandleCallback)
		}

		// 4. MCP Streamable HTTP / SSE Endpoint with Identity Authentication
		handleMCP := func(w http.ResponseWriter, r *http.Request) {
			reqCtx := r.Context()
			authenticated := false

			// A. Check OAuth 2.1 Access Token first
			if oauthServer != nil {
				if userID, err := oauthServer.ValidateAccessToken(r); err == nil && userID != "" {
					callerID := userID
					var identCfg IdentityConfig
					for id, c := range cfg.Identities {
						if id == userID || c.MatchesEmail(id, userID) {
							callerID = id
							identCfg = c
							break
						}
					}
					reqCtx = WithIdentity(reqCtx, callerID, identCfg)
					authenticated = true
				}
			}

			// B. Check Google session cookie or bearer token if not yet authenticated
			if !authenticated && googleAuthHandler != nil {
				if userEmail, ok := googleAuthHandler.AuthenticateRequest(r); ok {
					callerID := userEmail
					var identCfg IdentityConfig
					for id, c := range cfg.Identities {
						if c.MatchesEmail(id, userEmail) {
							callerID = id
							identCfg = c
							break
						}
					}
					reqCtx = WithIdentity(reqCtx, callerID, identCfg)
					authenticated = true
				}
			}

			// C. Check Static Token or Header Authentication (X-API-Key, Authorization: Bearer <static>, X-Client-Id)
			if !authenticated {
				authHeader := r.Header.Get("Authorization")
				token := ""
				if strings.HasPrefix(authHeader, "Bearer ") {
					token = strings.TrimPrefix(authHeader, "Bearer ")
				} else if k := r.Header.Get("X-API-Key"); k != "" {
					token = k
				} else if id := r.Header.Get("X-Client-Id"); id != "" {
					token = id
				}

				if token != "" {
					if id, identCfg, ok := proxy.ResolveIdentity(token); ok {
						reqCtx = WithIdentity(reqCtx, id, identCfg)
						authenticated = true
					}
				}
			}

			// D. If no identities are configured in proxy, allow open access
			if !authenticated && len(cfg.Identities) == 0 {
				authenticated = true
			}

			// E. Enforce authentication
			if !authenticated {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s", resource_metadata="%s/.well-known/oauth-protected-resource"`, cfg.Settings.PublicURL, cfg.Settings.PublicURL))
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"error":             "unauthorized",
					"message":           "Authentication required. Connect via OAuth 2.1 or provide a valid Bearer token.",
					"resource_metadata": fmt.Sprintf("%s/.well-known/oauth-protected-resource", cfg.Settings.PublicURL),
				})
				return
			}

			mcpHTTPHandler.ServeHTTP(w, r.WithContext(reqCtx))
		}

		mux.HandleFunc("/mcp", handleMCP)
		mux.HandleFunc("/mcp/", handleMCP)

		// 5. OAuth2 Endpoints for Upstream Per-User Delegation
		NewAdmin(proxy, googleAuthHandler, *configPath, logger).Register(mux)

		if proxy.OAuthManager() != nil {
			mux.HandleFunc("/oauth/connect/", proxy.OAuthManager().HandleConnect)
			mux.HandleFunc("/oauth/callback", proxy.OAuthManager().HandleCallback)
			mux.HandleFunc("/oauth/callback/", proxy.OAuthManager().HandleCallback)
			mux.HandleFunc("/oauth/status", proxy.OAuthManager().HandleStatus)
			mux.HandleFunc("/oauth/disconnect/", proxy.OAuthManager().HandleDisconnect)
		}

		httpServer := &http.Server{
			Addr:         *listenAddr,
			Handler:      mux,
			ReadTimeout:  120 * time.Second,
			WriteTimeout: 120 * time.Second,
		}

		go func() {
			<-ctx.Done()
			shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancelShutdown()
			_ = httpServer.Shutdown(shutdownCtx)
		}()

		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("http server failed", "err", err)
			os.Exit(1)
		}
		return
	}

	// -------------------------------------------------------------
	// MODE B: STDIO Mode (default)
	// -------------------------------------------------------------
	logger.Info("starting mcp-search-proxy in STDIO mode", "version", version)

	// Attach STDIO caller identity if provided via flag
	baseCtx := ctx
	if *clientID != "" {
		if id, identCfg, ok := proxy.ResolveIdentity(*clientID); ok {
			baseCtx = WithIdentity(baseCtx, id, identCfg)
			logger.Info("running STDIO session with caller identity", "client_id", id)
		} else {
			logger.Warn("client-id flag provided but not found in config identities", "client_id", *clientID)
		}
	}

	var stdoutMu sync.Mutex
	writeOutput := func(b []byte) {
		stdoutMu.Lock()
		defer stdoutMu.Unlock()
		b = append(b, '\n')
		_, _ = os.Stdout.Write(b)
	}

	reader := bufio.NewReader(os.Stdin)
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			if err == io.EOF {
				break
			}
			logger.Error("error reading stdin", "err", err)
			break
		}

		lineCopy := make([]byte, len(line))
		copy(lineCopy, line)

		go func(data []byte) {
			var rpcReq jsonRPCRequest
			if err := json.Unmarshal(data, &rpcReq); err != nil {
				return
			}

			// Direct tool execution passthrough
			if rpcReq.Method == "tools/call" && rpcReq.Params != nil {
				var tp toolCallParams
				if err := json.Unmarshal(rpcReq.Params, &tp); err == nil {
					builtin := map[string]bool{
						"list_servers": true, "search_tools": true,
						"call_tool": true, "describe_tool": true,
						"get_metrics": true, "reload_config": true,
					}
					if !builtin[tp.Name] && proxy.HasTool(tp.Name) {
						logger.Debug("direct tool passthrough", "tool", tp.Name)
						callRes, callErr := proxy.CallTool(baseCtx, tp.Name, tp.Arguments)
						if callErr != nil {
							callRes = mcp.NewToolResultError(callErr.Error())
						}

						respMap := map[string]any{
							"jsonrpc": "2.0",
							"id":      rpcReq.ID,
							"result":  callRes,
						}
						respBytes, _ := json.Marshal(respMap)
						writeOutput(respBytes)
						return
					}
				}
			}

			// Standard MCP server request handling
			resp := s.HandleMessage(baseCtx, data)
			if resp != nil {
				respBytes, err := json.Marshal(resp)
				if err == nil {
					writeOutput(respBytes)
				}
			}
		}(lineCopy)
	}
}

func resolveCaller(ctx context.Context, cfg *Config) (context.Context, *CallerIdentity, string) {
	callerID := ""
	ident := GetCallerIdentity(ctx)
	if ident != nil {
		callerID = ident.ID
	}
	if callerID == "" {
		for id := range cfg.Identities {
			callerID = id
			break
		}
	}
	if ident == nil && callerID != "" {
		if idCfg, ok := cfg.Identities[callerID]; ok {
			ident = &CallerIdentity{ID: callerID, Config: idCfg}
		} else {
			ident = &CallerIdentity{ID: callerID}
		}
		ctx = WithCallerIdentity(ctx, ident)
	}
	return ctx, ident, callerID
}
