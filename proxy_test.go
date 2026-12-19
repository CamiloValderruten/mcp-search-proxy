package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

func TestSearchToolsFormatConcise(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)
	ctx := context.Background()

	p.serverDescs["database"] = "Relational SQL database queries and analytics"
	p.tools["query_sql"] = &RegisteredTool{
		ServerName: "database",
		Tool: mcp.Tool{
			Name:        "query_sql",
			Description: "Execute a read-only SQL query on the database",
			InputSchema: mcp.ToolInputSchema{
				Type: "object",
				Properties: map[string]any{
					"query": map[string]any{"type": "string"},
				},
				Required: []string{"query"},
			},
		},
	}

	p.serverDescs["github"] = "GitHub issues, PRs, and commits"
	p.tools["create_issue"] = &RegisteredTool{
		ServerName: "github",
		Tool: mcp.Tool{
			Name:        "create_issue",
			Description: "Create a new issue in a GitHub repository",
		},
	}

	// Search for "sql"
	res := p.SearchToolsFormatConcise(ctx, "sql", 5)
	if !contains(res, "query_sql") {
		t.Fatalf("expected query_sql in search result, got: %s", res)
	}

	// Search by server description "relational"
	resRel := p.SearchToolsFormatConcise(ctx, "relational", 5)
	if !contains(resRel, "query_sql") {
		t.Fatalf("expected query_sql when searching for server description 'relational', got: %s", resRel)
	}

	// Wildcard search
	resAll := p.SearchToolsFormatConcise(ctx, "*", 5)
	if !contains(resAll, "query_sql") || !contains(resAll, "create_issue") {
		t.Fatalf("expected all tools in wildcard search, got: %s", resAll)
	}
}

func TestSecurityPolicies(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)

	// Read-only server
	regRO := &RegisteredTool{
		ServerName: "production-db",
		Tool: mcp.Tool{
			Name: "delete_user",
		},
		ServerConfig: ServerConfig{
			ReadOnly: true,
		},
	}

	err := p.enforcePolicy(regRO, nil)
	if err == nil {
		t.Fatal("expected policy rejection for delete_user on read-only server")
	}

	// Blacklisted tool
	regBlacklist := &RegisteredTool{
		ServerName: "admin-tools",
		Tool: mcp.Tool{
			Name: "drop_database",
		},
		ServerConfig: ServerConfig{
			BlockedTools: []string{"drop_*"},
		},
	}

	errBL := p.enforcePolicy(regBlacklist, nil)
	if errBL == nil {
		t.Fatal("expected policy rejection for blacklisted tool drop_database")
	}
}

func TestIdentityRBAC(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)

	p.serverDescs["github"] = "GitHub repos and PRs"
	p.tools["create_pr"] = &RegisteredTool{
		ServerName: "github",
		Tool:       mcp.Tool{Name: "create_pr"},
	}

	p.serverDescs["orders"] = "Shopping orders"
	p.clients["github"] = nil
	p.clients["orders"] = nil
	p.tools["get_orders"] = &RegisteredTool{
		ServerName: "orders",
		Tool:       mcp.Tool{Name: "get_orders"},
	}

	// 1. Restricted Identity: only allowed "orders"
	ctxRestricted := WithIdentity(context.Background(), "restricted-agent", IdentityConfig{
		AllowedServers: []string{"orders"},
		ReadOnly:       true,
	})

	// Check ListServers filtering
	servers := p.ListServers(ctxRestricted)
	if len(servers) != 1 || servers[0].Name != "orders" {
		t.Fatalf("expected only 'orders' server for restricted identity, got: %v", servers)
	}

	// Check SearchTools filtering: should find get_orders, but NOT create_pr
	searchRes := p.SearchToolsFormatConcise(ctxRestricted, "*", 10)
	if contains(searchRes, "create_pr") {
		t.Fatalf("restricted identity should NOT see create_pr in search results")
	}
	if !contains(searchRes, "get_orders") {
		t.Fatalf("restricted identity SHOULD see get_orders")
	}
}

func TestEnvVarExpansion(t *testing.T) {
	os.Setenv("TEST_MCP_TOKEN", "secret123")
	defer os.Unsetenv("TEST_MCP_TOKEN")

	tmpFile, err := os.CreateTemp("", "mcp_cfg_*.json")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(tmpFile.Name())

	content := `{
		"mcpServers": {
			"dummy": {
				"command": "echo",
				"args": ["${TEST_MCP_TOKEN}"]
			}
		}
	}`
	_ = os.WriteFile(tmpFile.Name(), []byte(content), 0644)

	cfg, err := LoadConfig(tmpFile.Name())
	if err != nil {
		t.Fatalf("failed to load config: %v", err)
	}

	if cfg.MCPServers["dummy"].Args[0] != "secret123" {
		t.Fatalf("expected secret123, got %s", cfg.MCPServers["dummy"].Args[0])
	}
}

func TestOAuthToolAuthorization(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)

	tmpDir, err := os.MkdirTemp("", "oauth_proxy_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	vaultStore, _ := NewEncryptedFileTokenStore(filepath.Join(tmpDir, "vault.enc"), "key-12345")
	p.SetTokenStore(vaultStore)

	oauthMgr := NewOAuthManager(vaultStore, p.secretMgr, "http://localhost:8080", map[string]ServerConfig{
		"oauth-server": {
			AuthType: "oauth2_pkce_per_user",
			OAuth2: &OAuthServerConfig{
				ClientID: "cid",
				AuthURL:  "http://auth.example.com",
				TokenURL: "http://token.example.com",
			},
		},
	}, logger)
	p.SetOAuthManager(oauthMgr)

	p.tools["fetch_data"] = &RegisteredTool{
		ServerName: "oauth-server",
		Tool:       mcp.Tool{Name: "fetch_data"},
		ServerConfig: ServerConfig{
			AuthType: "oauth2_pkce_per_user",
		},
	}

	ctx := WithIdentity(context.Background(), "alice", IdentityConfig{
		AllowedServers: []string{"oauth-server"},
	})

	// 1. Call without token must fail with clear actionable connect URL
	_, callErr := p.CallTool(ctx, "fetch_data", nil)
	if callErr == nil {
		t.Fatal("expected error for unauthenticated oauth server, got nil")
	}
	if !contains(callErr.Error(), "authentication required") || !contains(callErr.Error(), "http://localhost:8080/oauth/connect/oauth-server?caller=alice") {
		t.Fatalf("expected connect URL in error message, got: %v", callErr)
	}

	// 2. Put active token for alice in vault
	_ = vaultStore.Put(ctx, "alice", "oauth-server", &TokenSet{
		AccessToken: "alice_live_token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	})

	// Now token check passes! (We don't have a real upstream client connected, so it will fail after token check at client.CallTool or succeed if mocked)
	// But the auth error should be gone.
	_, callErr2 := p.CallTool(ctx, "fetch_data", nil)
	if callErr2 != nil && contains(callErr2.Error(), "authentication required") {
		t.Fatalf("expected oauth token check to pass, but got auth error: %v", callErr2)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || (len(s) > 0 && len(substr) > 0 && (stringContains(s, substr))))
}

func stringContains(s, substr string) bool {
	for i := 0; i+len(substr) <= len(s); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestProxyToolAccessors(t *testing.T) {
	p := NewProxy(slog.Default(), 5*time.Second)
	p.tools["tool1"] = &RegisteredTool{ServerName: "server1", Tool: mcp.Tool{Name: "tool1"}}

	if !p.HasTool("tool1") {
		t.Errorf("Expected HasTool to return true")
	}
	if p.HasTool("non-existent") {
		t.Errorf("Expected HasTool to return false")
	}

	_, _, ok1 := p.GetTool("tool1")
	if !ok1 {
		t.Errorf("Expected GetTool to return ok for tool1")
	}
	_, _, ok2 := p.GetTool("non-existent")
	if ok2 {
		t.Errorf("Expected GetTool to return false for non-existent")
	}
}

func TestProxyGetMetrics(t *testing.T) {
	p := NewProxy(slog.Default(), 5*time.Second)

	p.clients["server1"] = nil
	p.tools["tool1"] = &RegisteredTool{}

	m := p.GetMetrics()
	if m.ActiveUpstreams != 1 {
		t.Errorf("Expected 1 active upstream, got %d", m.ActiveUpstreams)
	}
	if m.IndexedTools != 1 {
		t.Errorf("Expected 1 indexed tool, got %d", m.IndexedTools)
	}
}

func TestProxyResolveIdentity(t *testing.T) {
	p := NewProxy(slog.Default(), 5*time.Second)
	// We need to set identities on the proxy
	p.mu.Lock()
	p.identities = map[string]IdentityConfig{
		"admin": {Token: "admin-token", ReadOnly: false},
	}
	p.mu.Unlock()

	// Test Bearer token resolution
	name, id, ok := p.ResolveIdentity("admin-token")
	if !ok || name != "admin" || id.ReadOnly {
		t.Errorf("Failed to resolve identity")
	}

	_, _, ok2 := p.ResolveIdentity("bad-token")
	if ok2 {
		t.Errorf("Should not resolve bad token")
	}
}

func TestProxyReloadConfig(t *testing.T) {
	p := NewProxy(slog.Default(), 5*time.Second)
	cfg := &Config{
		MCPServers: map[string]ServerConfig{},
	}
	// just test it does not panic
	_ = p.ReloadConfig(context.Background(), cfg)

	if len(p.clients) != 0 {
		t.Errorf("Expected clients to be empty")
	}
}

func TestProxyComputeCacheKey(t *testing.T) {
	p := NewProxy(slog.Default(), 5*time.Second)

	args := map[string]interface{}{"a": 1, "b": "test"}
	key1 := p.computeCacheKey("server1", "tool1", args)
	key2 := p.computeCacheKey("server1", "tool1", args)

	if key1 != key2 {
		t.Errorf("Expected identical cache keys")
	}
}

func TestProxyInitUpstreams(t *testing.T) {
	logger := slog.Default()
	p := NewProxy(logger, 5*time.Second)

	cfg := &Config{
		MCPServers: map[string]ServerConfig{
			"dummy": {
				Command: "echo",
				Args:    []string{"hello"},
			},
		},
	}

	// This will start it and fail fast since echo exits immediately,
	// but it gets coverage.
	_ = p.InitUpstreams(context.Background(), cfg)
}

func TestSemanticSearchRelevanceAndElbowCutoff(t *testing.T) {
	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req openAIEmbeddingRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		resp := openAIEmbeddingResponse{
			Data: []openAIEmbeddingData{
				{Embedding: []float32{1.0, 0.0, 0.0}},
			},
		}
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer mockServer.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)
	p.embedder = NewEmbedder("test-key", "test-model", mockServer.URL)

	// Tool 1: High similarity (1.0)
	p.tools["tool_exact"] = &RegisteredTool{
		ServerName: "server1",
		Tool:       mcp.Tool{Name: "tool_exact", Description: "Exact tool"},
	}
	p.toolVectors["tool_exact"] = []float32{1.0, 0.0, 0.0}

	// Tool 2: High similarity (0.95, diff 0.05 < 0.12)
	p.tools["tool_close"] = &RegisteredTool{
		ServerName: "server1",
		Tool:       mcp.Tool{Name: "tool_close", Description: "Close tool"},
	}
	p.toolVectors["tool_close"] = []float32{0.95, 0.312, 0.0}

	// Tool 3: Below elbow cutoff (sim ~ 0.70, diff 0.30 > 0.12)
	p.tools["tool_distant"] = &RegisteredTool{
		ServerName: "server1",
		Tool:       mcp.Tool{Name: "tool_distant", Description: "Distant tool"},
	}
	p.toolVectors["tool_distant"] = []float32{0.70, 0.714, 0.0}

	// Tool 4: Below absolute floor (sim ~ 0.30 < 0.45)
	p.tools["tool_unrelated"] = &RegisteredTool{
		ServerName: "server1",
		Tool:       mcp.Tool{Name: "tool_unrelated", Description: "Unrelated tool"},
	}
	p.toolVectors["tool_unrelated"] = []float32{0.30, 0.95, 0.0}

	res := p.SearchToolsFormatConcise(context.Background(), "query", 8)
	if !contains(res, "tool_exact") {
		t.Fatalf("expected tool_exact to be in results, got: %s", res)
	}
	if !contains(res, "tool_close") {
		t.Fatalf("expected tool_close to be in results, got: %s", res)
	}
	if contains(res, "tool_distant") {
		t.Fatalf("expected tool_distant to be dropped by elbow cutoff, got: %s", res)
	}
	if contains(res, "tool_unrelated") {
		t.Fatalf("expected tool_unrelated to be dropped below 0.45 threshold, got: %s", res)
	}
}

func TestHasValidTokenAndEnsureServerIndexed(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)

	vaultStore, err := NewEncryptedFileTokenStore(filepath.Join(t.TempDir(), "vault.enc"), "test-key-1234")
	if err != nil {
		t.Fatalf("failed to create vault: %v", err)
	}
	p.SetTokenStore(vaultStore)

	ctx := context.Background()
	if p.HasValidToken(ctx, "alice", "notes") {
		t.Fatalf("expected no valid token initially")
	}

	_ = vaultStore.Put(ctx, "alice", "notes", &TokenSet{
		AccessToken: "test-token",
		ExpiresAt:   time.Now().Add(1 * time.Hour),
	})

	if !p.HasValidToken(ctx, "alice", "notes") {
		t.Fatalf("expected valid token for alice")
	}

	// Server marked with error initially
	p.serverConfigs["notes"] = ServerConfig{Command: "false"}
	p.serverErrors["notes"] = "401 unauthorized"
	servers := p.ListServers(WithCallerIdentity(ctx, &CallerIdentity{ID: "alice"}))
	// Because alice has valid token, ListServers should not mark notes as error
	for _, s := range servers {
		if s.Name == "notes" && s.Status == "error" {
			t.Fatalf("expected notes status to be ok for authenticated caller, got error")
		}
	}
}

func haTool(name, desc string, props map[string]any, required []string) *RegisteredTool {
	return &RegisteredTool{
		ServerName: "home-assistant",
		Tool: mcp.Tool{
			Name:        name,
			Description: desc,
			InputSchema: mcp.ToolInputSchema{Type: "object", Properties: props, Required: required},
		},
	}
}

func TestSearchRankingAndFormat(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)
	ctx := context.Background()

	p.serverDescs["home-assistant"] = "Home Assistant smart home control: turn on lights, room temperature and humidity, cameras, snapshots, and automations."
	longBackup := "Manage Home Assistant backups, including creating, restoring, and downloading archives. " + strings.Repeat("Archive retention policy applies to each stored backup. ", 40) + "A light indicator shows progress."
	p.tools["home-assistant:ha_call_service"] = haTool("ha_call_service", "Call a service, such as turn on a light.", map[string]any{
		"domain": map[string]any{"type": "string"},
	}, []string{"domain"})
	p.tools["home-assistant:ha_manage_backup"] = haTool("ha_manage_backup", longBackup, nil, nil)
	p.tools["home-assistant:ha_config_set_automation"] = haTool("ha_config_set_automation", "Write an automation configuration document with triggers, conditions, and actions.", nil, nil)
	p.tools["home-assistant:ha_config_get_dashboard"] = haTool("ha_config_get_dashboard", "Get a Lovelace dashboard document.", nil, nil)
	p.tools["home-assistant:ha_remove_entity"] = haTool("ha_remove_entity", "Remove an entity from the entity registry.", nil, nil)
	p.tools["home-assistant:ha_get_state"] = haTool("ha_get_state", "Get the state of one or more entities, including a room temperature sensor.", nil, nil)
	p.tools["home-assistant:ha_get_history"] = haTool("ha_get_history", "Get history for an entity such as a temperature sensor.", nil, nil)
	p.tools["home-assistant:ha_search"] = haTool("ha_search", "Search entities, areas, and devices.", nil, nil)
	p.tools["home-assistant:ha_set_area_or_floor"] = haTool("ha_set_area_or_floor", "Assign a device to an area such as the room.", nil, nil)
	p.tools["home-assistant:ha_get_camera_image"] = haTool("ha_get_camera_image", "Get a camera snapshot image.", nil, nil)

	room := p.SearchTools(ctx, "room temperature", "", 8)
	if strings.Contains(room, "ha_config_get_dashboard") || strings.Contains(room, "ha_remove_entity") || strings.Contains(room, "ha_config_set_automation") {
		t.Fatalf("server-description bleed survived: %s", room)
	}
	first := firstTool(room)
	if first != "home-assistant:ha_get_state" {
		t.Fatalf("room temperature top = %s\n%s", first, room)
	}
	if !strings.Contains(room, "ha_get_history") || !strings.Contains(room, "ha_set_area_or_floor") {
		t.Fatalf("expected history and area tools, got: %s", room)
	}

	lights := p.SearchTools(ctx, "light turn on home assistant", "", 8)
	if firstTool(lights) != "home-assistant:ha_call_service" {
		t.Fatalf("light turn on top = %s\n%s", firstTool(lights), lights)
	}
	if strings.Contains(lights, "ha_config_set_automation") {
		t.Fatalf("unrelated config tool leaked into light search: %s", lights)
	}
	callPos := strings.Index(lights, "ha_call_service")
	backupPos := strings.Index(lights, "ha_manage_backup")
	if backupPos >= 0 && backupPos < callPos {
		t.Fatalf("long backup description outranked ha_call_service: %s", lights)
	}

	cam := p.SearchTools(ctx, "camera snapshot", "", 8)
	if !strings.Contains(cam, "Found 1 matching tools") || !strings.Contains(cam, "home-assistant:ha_get_camera_image") {
		t.Fatalf("camera snapshot = %s", cam)
	}
	if strings.Contains(cam, "ha_call_service") {
		t.Fatalf("camera snapshot should be a single tool, got: %s", cam)
	}

	filtered := p.SearchTools(ctx, "temperature", "home-assistant", 3)
	if strings.Count(filtered, "home-assistant:") > 3 {
		t.Fatalf("limit 3 not applied: %s", filtered)
	}
	if strings.Contains(filtered, "orders-mcp:") {
		t.Fatalf("server filter failed: %s", filtered)
	}

	p.serverDescs["orders-mcp"] = "Retail order lookup"
	optional := map[string]any{}
	for i := 0; i < 12; i++ {
		optional[fmt.Sprintf("opt%d", i)] = map[string]any{"type": "string"}
	}
	props := map[string]any{
		"vendor":  map[string]any{"type": "string", "enum": []any{"amazon", "walmart", "target", "temu", "bjs"}},
		"account": map[string]any{"type": "string"},
		"limit":   map[string]any{"type": "integer"},
	}
	for k, v := range optional {
		props[k] = v
	}
	p.tools["orders-mcp:get_orders"] = &RegisteredTool{
		ServerName: "orders-mcp",
		Tool: mcp.Tool{
			Name:        "get_orders",
			Description: "Search orders.\nFor Amazon, ALWAYS query both the personal and household accounts before deciding an order is missing. " + strings.Repeat("extra detail ", 30),
			InputSchema: mcp.ToolInputSchema{
				Type:       "object",
				Properties: props,
				Required:   []string{"vendor"},
			},
		},
	}
	p.tools["orders-mcp:list_vendor_status"] = &RegisteredTool{
		ServerName: "orders-mcp",
		Tool:       mcp.Tool{Name: "list_vendor_status", Description: "List amazon orders vendor status."},
	}

	orders := p.SearchTools(ctx, "amazon orders", "", 8)
	if !strings.Contains(orders, `vendor: "amazon"|"walmart"|"target"|"temu"|"bjs"`) {
		t.Fatalf("enum not inlined: %s", orders)
	}
	sig := signatureLine(orders, "orders-mcp:get_orders")
	if !strings.HasPrefix(sig, "vendor:") {
		t.Fatalf("required vendor should lead the signature, got %s", sig)
	}
	if !strings.Contains(sig, "... (+6 optional)") {
		t.Fatalf("optional params not truncated, got %s", sig)
	}
	if !strings.Contains(orders, "**`orders-mcp:list_vendor_status`**`()`") {
		t.Fatalf("zero-arg tool not explicit: %s", orders)
	}
	if strings.Contains(orders, "\nFor Amazon") {
		t.Fatalf("description leaked a newline: %s", orders)
	}
	if !strings.Contains(orders, "For Amazon, ALWAYS query") {
		t.Fatalf("caveat was cut off: %s", orders)
	}
	if strings.Contains(orders, "extra det...") || strings.Contains(orders, "deta...") {
		t.Fatalf("description truncated mid-word: %s", orders)
	}
	if !strings.Contains(orders, "describe_tool(tool_name=") {
		t.Fatalf("footer missing describe_tool hint: %s", orders)
	}

	pad := strings.Repeat("configuration guidance for authors. ", 12) + "turn on the light in this buried example."
	p.tools["home-assistant:ha_buried_example"] = haTool("ha_buried_example", pad, nil, nil)
	for i := 0; i < 14; i++ {
		name := fmt.Sprintf("ha_filler_%d", i)
		p.tools["home-assistant:"+name] = haTool(name, "A light switch helper.", nil, nil)
	}
	buried := p.SearchTools(ctx, "light", "home-assistant", 8)
	if strings.Contains(buried, "ha_buried_example") {
		t.Fatalf("buried example outranked tools that say light up front: %s", buried)
	}

	p.tools["home-assistant:ha_false_hit"] = haTool("ha_false_hit", "Send the response back to the caller.", map[string]any{
		"return_response": map[string]any{"type": "boolean"},
	}, nil)
	turned := p.SearchTools(ctx, "turn", "home-assistant", 8)
	if strings.Contains(turned, "ha_false_hit") {
		t.Fatalf("substring turn matched return_response: %s", turned)
	}
	if !strings.Contains(turned, "ha_call_service") {
		t.Fatalf("expected the tool that says turn, got: %s", turned)
	}

	// Equal lexical scores: the more-used tool wins the tie.
	p.tools["home-assistant:ha_alpha"] = haTool("ha_alpha", "Read the porch sensor.", nil, nil)
	p.tools["home-assistant:ha_zeta"] = haTool("ha_zeta", "Read the porch sensor.", nil, nil)
	p.noteToolCall("home-assistant", "ha_zeta")
	tied := p.SearchTools(ctx, "porch sensor", "home-assistant", 2)
	if firstTool(tied) != "home-assistant:ha_zeta" {
		t.Fatalf("usage tie-break wanted ha_zeta first, got %s\n%s", firstTool(tied), tied)
	}
}

func TestSearchRoughEdges(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)
	ctx := context.Background()

	p.serverDescs["baby-tracker"] = "Baby tracking: sleep logs, feeding, and diaper changes."
	p.tools["baby-tracker:hb_list_sleep"] = &RegisteredTool{
		ServerName: "baby-tracker",
		Tool:       mcp.Tool{Name: "hb_list_sleep", Description: "List sleep intervals."},
	}
	p.tools["baby-tracker:hb_list_feeds"] = &RegisteredTool{
		ServerName: "baby-tracker",
		Tool: mcp.Tool{
			Name:        "hb_list_feeds",
			Description: "List feeding intervals.",
			InputSchema: mcp.ToolInputSchema{
				Type: "object",
				Properties: map[string]any{
					"child_uid": map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}},
					"start":     map[string]any{"anyOf": []any{map[string]any{"type": "string"}, map[string]any{"type": "null"}}},
				},
			},
		},
	}
	p.tools["orders-mcp:search_gmail_receipts"] = &RegisteredTool{
		ServerName: "orders-mcp",
		Tool:       mcp.Tool{Name: "search_gmail_receipts", Description: "Search receipts from several merchants."},
	}

	feeds := p.SearchTools(ctx, "baby sleep feed", "", 8)
	if !strings.Contains(feeds, "baby-tracker:hb_list_feeds") {
		t.Fatalf("feed did not match feeding: %s", feeds)
	}
	if !strings.Contains(feeds, "child_uid?: string") || strings.Contains(feeds, "child_uid?: any") {
		t.Fatalf("nullable anyOf rendered as any: %s", feeds)
	}

	p.tools["mail:send_email"] = &RegisteredTool{
		ServerName: "mail",
		Tool:       mcp.Tool{Name: "send_email", Description: "Sends a new email."},
	}
	p.tools["mail:send_draft"] = &RegisteredTool{
		ServerName: "mail",
		Tool:       mcp.Tool{Name: "send_draft", Description: "Sends an existing draft. Prefer this over send_email when a draft already exists."},
	}
	mail := p.SearchTools(ctx, "send email", "", 8)
	if firstTool(mail) != "mail:send_email" {
		t.Fatalf("send email top = %s\n%s", firstTool(mail), mail)
	}

	callDesc := repeatWords("guide", 46) + " turn " + repeatWords("guide", 80) + " light " + repeatWords("guide", 200)
	groupDesc := repeatWords("guide", 150) + " bedroom lights " + repeatWords("guide", 70)
	p.tools["home-assistant:ha_call_service"] = haTool("ha_call_service", callDesc, nil, nil)
	p.tools["home-assistant:ha_config_set_group"] = haTool("ha_config_set_group", groupDesc, map[string]any{
		"all_on": map[string]any{"type": "boolean"},
	}, nil)
	lights := p.SearchTools(ctx, "turn on lights bedroom", "home-assistant", 8)
	if firstTool(lights) != "home-assistant:ha_call_service" {
		t.Fatalf("turn on lights bedroom top = %s\n%s", firstTool(lights), lights)
	}
}

func TestArgumentErrorIncludesSignature(t *testing.T) {
	reg := &RegisteredTool{
		ServerName: "mcp-gsheets",
		Tool: mcp.Tool{
			Name: "sheets_batch_get_values",
			InputSchema: mcp.ToolInputSchema{
				Type: "object",
				Properties: map[string]any{
					"spreadsheetId": map[string]any{"type": "string"},
					"ranges":        map[string]any{"type": "array"},
					"valueRenderOption": map[string]any{
						"type": "string",
						"enum": []any{"FORMATTED_VALUE", "UNFORMATTED_VALUE", "FORMULA"},
					},
				},
				Required: []string{"spreadsheetId", "ranges"},
			},
		},
	}
	badKey := withArgumentSignature(reg, &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{mcp.TextContent{Type: "text", Text: "`entity`: unknown parameter, did you mean `entity_id`?"}},
	})
	text := callResultText(badKey)
	if !strings.Contains(text, `spreadsheetId: string`) || !strings.Contains(text, `"FORMATTED_VALUE"|"UNFORMATTED_VALUE"|"FORMULA"`) {
		t.Fatalf("signature missing from validation error: %s", text)
	}

	badEnum := withArgumentSignature(reg, &mcp.CallToolResult{
		Content: []mcp.Content{mcp.TextContent{Type: "text", Text: "Error: Invalid request\n\nInvalid value at 'value_render_option', \"NOPE\""}},
	})
	if !strings.Contains(callResultText(badEnum), `"FORMATTED_VALUE"|"UNFORMATTED_VALUE"|"FORMULA"`) {
		t.Fatalf("bad enum did not include allowed values: %s", callResultText(badEnum))
	}

	soft := withArgumentSignature(reg, &mcp.CallToolResult{
		Content: []mcp.Content{mcp.TextContent{Type: "text", Text: "Error: spreadsheetId is required and must be a string"}},
	})
	if !strings.Contains(callResultText(soft), "Signature:") {
		t.Fatalf("non-isError validation text was left bare: %s", callResultText(soft))
	}

	auth := withArgumentSignature(reg, &mcp.CallToolResult{
		IsError: true,
		Content: []mcp.Content{mcp.TextContent{Type: "text", Text: "authentication required: server \"mcp-gsheets\" requires authorization"}},
	})
	if strings.Contains(callResultText(auth), "Signature:") {
		t.Fatalf("auth error should not grow a signature: %s", callResultText(auth))
	}

	okRes := withArgumentSignature(reg, &mcp.CallToolResult{
		Content: []mcp.Content{mcp.TextContent{Type: "text", Text: "A1 is required reading for this range"}},
	})
	if strings.Contains(callResultText(okRes), "Signature:") {
		t.Fatalf("ordinary text matched validation: %s", callResultText(okRes))
	}
}

func TestIdentifierNameSearch(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, 5*time.Second)
	ctx := context.Background()
	add := func(name, desc string) {
		p.tools["mcp-gsheets:"+name] = &RegisteredTool{
			ServerName: "mcp-gsheets",
			Tool:       mcp.Tool{Name: name, Description: desc},
		}
	}
	add("sheets_batch_get_values", "Read ranges from a spreadsheet.")
	add("sheets_batch_update_values", "Write ranges to a spreadsheet.")
	add("sheets_insert_rows", "Insert empty rows.")
	add("sheets_get_values", "Read one range.")
	add("sheets_delete_rows", "Delete rows.")
	p.tools["other:batchGetValues"] = &RegisteredTool{
		ServerName: "other",
		Tool:       mcp.Tool{Name: "batchGetValues", Description: "Camel case reader."},
	}

	got := p.SearchTools(ctx, "batch_get_values batch_update_values insert_rows", "mcp-gsheets", 8)
	for _, name := range []string{"sheets_batch_get_values", "sheets_batch_update_values", "sheets_insert_rows"} {
		if !strings.Contains(got, "mcp-gsheets:"+name) {
			t.Fatalf("missing %s\n%s", name, got)
		}
	}
	if strings.Contains(got, "No tools found") {
		t.Fatal(got)
	}
	camel := p.SearchTools(ctx, "batch_get_values", "other", 5)
	if !strings.Contains(camel, "other:batchGetValues") {
		t.Fatalf("camelCase name not found: %s", camel)
	}
}

func TestReloadClosesRetiredStdio(t *testing.T) {
	marker := "mcp-proxy-retire-test"
	c, err := client.NewStdioMCPClient("bash", nil, "-c", "sleep 60 # "+marker)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewProxy(logger, time.Second)
	p.clients["retired"] = c
	p.serverConfigs["retired"] = ServerConfig{}
	p.tools["retired:do_thing"] = &RegisteredTool{ServerName: "retired", Tool: mcp.Tool{Name: "do_thing"}}

	p.closeRetiredUpstreams(map[string]ServerConfig{"kept": {}})

	if _, ok := p.clients["retired"]; ok {
		t.Fatal("retired client still mapped")
	}
	if _, ok := p.tools["retired:do_thing"]; ok {
		t.Fatal("retired tool still indexed")
	}
	out, err := exec.Command("pgrep", "-f", marker).Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		t.Fatalf("retired stdio process still running: %s", out)
	}
}

func repeatWords(word string, n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = word
	}
	return strings.Join(parts, " ")
}

func firstTool(result string) string {
	const marker = "**`"
	i := strings.Index(result, marker)
	if i < 0 {
		return ""
	}
	rest := result[i+len(marker):]
	j := strings.Index(rest, "`")
	if j < 0 {
		return ""
	}
	return rest[:j]
}

func TestCallToolReconnectsAfterIdleSession(t *testing.T) {
	mcpServer := server.NewMCPServer("notes", "1.0")
	mcpServer.AddTool(mcp.NewTool("ping"), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return mcp.NewToolResultText("pong"), nil
	})
	httpServer := server.NewStreamableHTTPServer(mcpServer)
	defer func() { _ = httpServer.Shutdown(context.Background()) }()

	var mu sync.Mutex
	expired := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var msg struct {
			Method string `json:"method"`
		}
		_ = json.Unmarshal(body, &msg)

		mu.Lock()
		dead := expired
		mu.Unlock()
		if dead && msg.Method != "initialize" {
			if r.Header.Get("Mcp-Session-Id") == "" {
				http.Error(w, "Bad Request: Missing session ID", http.StatusBadRequest)
				return
			}
			http.Error(w, "Session not found", http.StatusNotFound)
			return
		}
		if msg.Method == "initialize" {
			mu.Lock()
			expired = false
			mu.Unlock()
		}
		httpServer.ServeHTTP(w, r)
	}))
	defer ts.Close()

	p := NewProxy(slog.New(slog.NewTextHandler(io.Discard, nil)), 5*time.Second)
	defer p.Close()
	cfg := ServerConfig{URL: ts.URL, Timeout: "5s"}
	if _, err := p.initSingleUpstream(context.Background(), "notes", cfg); err != nil {
		t.Fatalf("init upstream: %v", err)
	}

	res, err := p.CallTool(context.Background(), "notes:ping", nil)
	if err != nil {
		t.Fatalf("first call: %v", err)
	}
	if got := callResultText(res); got != "pong" {
		t.Fatalf("first call result = %q", got)
	}

	mu.Lock()
	expired = true
	mu.Unlock()

	res, err = p.CallTool(context.Background(), "notes:ping", nil)
	if err != nil {
		t.Fatalf("call after idle session expiry: %v", err)
	}
	if got := callResultText(res); got != "pong" {
		t.Fatalf("call after idle session expiry result = %q", got)
	}
}

func signatureLine(result, qualified string) string {
	needle := "**`" + qualified + "`**`("
	i := strings.Index(result, needle)
	if i < 0 {
		return ""
	}
	rest := result[i+len(needle):]
	j := strings.Index(rest, ")`")
	if j < 0 {
		return ""
	}
	return rest[:j]
}
