package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

type oauthState struct {
	State        string
	Caller       string
	Server       string
	CodeVerifier string
	RedirectURI  string
	ReturnTo     string
	CreatedAt    time.Time
}

// savedOAuthClient is the dynamically registered client for one upstream.
// It has to survive restarts: a new registration makes Cloudflare reject the
// refresh token with "Client ID mismatch".
type savedOAuthClient struct {
	ClientID     string   `json:"client_id"`
	ClientSecret string   `json:"client_secret,omitempty"`
	RedirectURI  string   `json:"redirect_uri,omitempty"`
	AuthURL      string   `json:"auth_url,omitempty"`
	TokenURL     string   `json:"token_url,omitempty"`
	Scopes       []string `json:"scopes,omitempty"`
}

type oauthTokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token,omitempty"`
	TokenType    string `json:"token_type,omitempty"`
	ExpiresIn    int64  `json:"expires_in,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Error        string `json:"error,omitempty"`
	ErrorDesc    string `json:"error_description,omitempty"`
}

// OAuthManager manages upstream OAuth2 authentication flows, callbacks, and token refreshes.
type OAuthManager struct {
	store     TokenStore
	secretMgr *SecretManager
	publicURL string
	servers   map[string]ServerConfig
	logger    *slog.Logger
	client    *http.Client

	statesMu sync.Mutex
	states   map[string]oauthState

	discoveredMu sync.RWMutex
	discovered   map[string]*DiscoveredOAuth

	clientsPath string
	savedMu     sync.Mutex
	saved       map[string]savedOAuthClient

	OnAuthorized func(serverName, caller string)
}

// DiscoveredOAuth holds dynamically discovered OAuth2 endpoints from an upstream MCP server.
type DiscoveredOAuth struct {
	ServerName          string   `json:"server_name"`
	ResourceMetadataURL string   `json:"resource_metadata_url,omitempty"`
	AuthServerURL       string   `json:"auth_server_url,omitempty"`
	AuthURL             string   `json:"auth_url"`
	TokenURL            string   `json:"token_url"`
	RegistrationURL     string   `json:"registration_url,omitempty"`
	ClientID            string   `json:"client_id,omitempty"`
	ClientSecret        string   `json:"client_secret,omitempty"`
	Scopes              []string `json:"scopes,omitempty"`
}

type protectedResourceMetadata struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

type authServerMetadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	RegistrationEndpoint  string   `json:"registration_endpoint"`
	ScopesSupported       []string `json:"scopes_supported"`
}

type dynamicClientRegistrationResponse struct {
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret,omitempty"`
}

// NewOAuthManager creates a new OAuthManager instance.
func NewOAuthManager(store TokenStore, secretMgr *SecretManager, publicURL string, servers map[string]ServerConfig, logger *slog.Logger) *OAuthManager {
	if publicURL == "" {
		publicURL = "http://localhost:8080"
	}
	publicURL = strings.TrimSuffix(publicURL, "/")

	m := &OAuthManager{
		store:       store,
		secretMgr:   secretMgr,
		publicURL:   publicURL,
		servers:     servers,
		logger:      logger,
		client:      &http.Client{Timeout: 30 * time.Second},
		states:      make(map[string]oauthState),
		discovered:  make(map[string]*DiscoveredOAuth),
		clientsPath: oauthClientsPath(),
		saved:       map[string]savedOAuthClient{},
	}
	m.loadSavedClients()
	return m
}

func oauthClientsPath() string {
	if p := os.Getenv("MCP_OAUTH_CLIENTS_PATH"); p != "" {
		if p == "-" {
			return ""
		}
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "mcp-search-proxy", "oauth-clients.json")
}

func (m *OAuthManager) loadSavedClients() {
	if m == nil || m.clientsPath == "" {
		return
	}
	data, err := os.ReadFile(m.clientsPath)
	if err != nil {
		return
	}
	var all map[string]savedOAuthClient
	if err := json.Unmarshal(data, &all); err != nil {
		if m.logger != nil {
			m.logger.Warn("ignoring unreadable oauth client file", "path", m.clientsPath, "err", err)
		}
		return
	}
	m.savedMu.Lock()
	m.saved = all
	m.savedMu.Unlock()
	if m.logger != nil {
		m.logger.Info("loaded persisted oauth clients", "count", len(all))
	}
}

func (m *OAuthManager) savedClient(server string) (savedOAuthClient, bool) {
	m.savedMu.Lock()
	defer m.savedMu.Unlock()
	c, ok := m.saved[server]
	return c, ok && c.ClientID != ""
}

func (m *OAuthManager) rememberClient(server string, disc *DiscoveredOAuth) {
	if m == nil || m.clientsPath == "" || disc == nil || disc.ClientID == "" {
		return
	}
	m.savedMu.Lock()
	defer m.savedMu.Unlock()
	if m.saved == nil {
		m.saved = map[string]savedOAuthClient{}
	}
	prev := m.saved[server]
	next := savedOAuthClient{
		ClientID:     disc.ClientID,
		ClientSecret: disc.ClientSecret,
		RedirectURI:  fmt.Sprintf("%s/oauth/callback", m.publicURL),
		AuthURL:      disc.AuthURL,
		TokenURL:     disc.TokenURL,
		Scopes:       disc.Scopes,
	}
	if next.ClientSecret == "" {
		next.ClientSecret = prev.ClientSecret
	}
	m.saved[server] = next
	data, err := json.MarshalIndent(m.saved, "", "  ")
	if err != nil {
		return
	}
	data = append(data, '\n')
	tmp := m.clientsPath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, m.clientsPath)
}

// UpdateServers updates the upstream server configs map on reload.
func (m *OAuthManager) UpdateServers(servers map[string]ServerConfig) {
	m.statesMu.Lock()
	defer m.statesMu.Unlock()
	m.servers = servers
}

func generateRandomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func pkceChallenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// DiscoverUpstreamOAuth probes an upstream MCP server for RFC 9728 and RFC 8414 metadata.
func (m *OAuthManager) DiscoverUpstreamOAuth(ctx context.Context, serverName, serverURL, wwwAuthHeader string) (*DiscoveredOAuth, error) {
	m.discoveredMu.RLock()
	if existing, found := m.discovered[serverName]; found && existing != nil {
		m.discoveredMu.RUnlock()
		return existing, nil
	}
	m.discoveredMu.RUnlock()

	// 1. Determine PRM URL
	prmURL := ""
	if wwwAuthHeader == "" {
		probeReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, serverURL, nil)
		if probeResp, probeErr := m.client.Do(probeReq); probeErr == nil {
			wwwAuthHeader = probeResp.Header.Get("WWW-Authenticate")
			if wwwAuthHeader == "" {
				wwwAuthHeader = probeResp.Header.Get("X-Amzn-Remapped-Www-Authenticate")
			}
			probeResp.Body.Close()
		}
	}

	if wwwAuthHeader != "" {
		if idx := strings.Index(wwwAuthHeader, "resource_metadata=\""); idx != -1 {
			sub := wwwAuthHeader[idx+len("resource_metadata=\""):]
			if endIdx := strings.Index(sub, "\""); endIdx != -1 {
				prmURL = sub[:endIdx]
			}
		}
	}

	if prmURL == "" {
		parsed, err := url.Parse(serverURL)
		if err != nil {
			return nil, fmt.Errorf("invalid server URL %q: %w", serverURL, err)
		}
		prmURL = fmt.Sprintf("%s://%s/.well-known/oauth-protected-resource", parsed.Scheme, parsed.Host)
	}

	m.logger.Info("probing upstream protected resource metadata", "server", serverName, "url", prmURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, prmURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")

	resp, err := m.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetching protected resource metadata: %w", err)
	}

	// Fallback to path-suffixed PRM if base returned 404
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		parsed, _ := url.Parse(serverURL)
		if parsed != nil && parsed.Path != "" && parsed.Path != "/" {
			altURL := fmt.Sprintf("%s://%s/.well-known/oauth-protected-resource%s", parsed.Scheme, parsed.Host, parsed.Path)
			m.logger.Info("retrying protected resource metadata with path", "server", serverName, "url", altURL)
			altReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, altURL, nil)
			altReq.Header.Set("Accept", "application/json")
			if altResp, altErr := m.client.Do(altReq); altErr == nil {
				resp = altResp
			}
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("protected resource metadata returned HTTP %d", resp.StatusCode)
	}

	var prm protectedResourceMetadata
	if err := json.NewDecoder(resp.Body).Decode(&prm); err != nil {
		return nil, fmt.Errorf("decoding protected resource metadata: %w", err)
	}

	if len(prm.AuthorizationServers) == 0 {
		return nil, fmt.Errorf("protected resource metadata listed no authorization servers")
	}

	asURL := prm.AuthorizationServers[0]
	m.logger.Info("discovered authorization server for upstream", "server", serverName, "as_url", asURL)

	// 2. Fetch Authorization Server Metadata (RFC 8414)
	asMetaURL := strings.TrimSuffix(asURL, "/") + "/.well-known/oauth-authorization-server"
	asReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, asMetaURL, nil)
	asReq.Header.Set("Accept", "application/json")

	asResp, asErr := m.client.Do(asReq)
	var asMeta authServerMetadata
	if asErr == nil && asResp.StatusCode == http.StatusOK {
		_ = json.NewDecoder(asResp.Body).Decode(&asMeta)
		asResp.Body.Close()
	} else {
		if asResp != nil {
			asResp.Body.Close()
		}
		// Fallback to OpenID configuration
		oidcMetaURL := strings.TrimSuffix(asURL, "/") + "/.well-known/openid-configuration"
		oidcReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, oidcMetaURL, nil)
		oidcReq.Header.Set("Accept", "application/json")
		if oidcResp, oidcErr := m.client.Do(oidcReq); oidcErr == nil && oidcResp.StatusCode == http.StatusOK {
			_ = json.NewDecoder(oidcResp.Body).Decode(&asMeta)
			oidcResp.Body.Close()
		}
	}

	if asMeta.AuthorizationEndpoint == "" || asMeta.TokenEndpoint == "" {
		return nil, fmt.Errorf("authorization server %q did not advertise authorization_endpoint or token_endpoint", asURL)
	}

	disc := &DiscoveredOAuth{
		ServerName:          serverName,
		ResourceMetadataURL: prmURL,
		AuthServerURL:       asURL,
		AuthURL:             asMeta.AuthorizationEndpoint,
		TokenURL:            asMeta.TokenEndpoint,
		RegistrationURL:     asMeta.RegistrationEndpoint,
		Scopes:              prm.ScopesSupported,
	}

	// Reuse the client that issued the current refresh token. Registering a
	// new one on every restart is what makes Cloudflare demand a new sign-in.
	if saved, ok := m.savedClient(serverName); ok && saved.ClientID != "" {
		disc.ClientID = saved.ClientID
		disc.ClientSecret = saved.ClientSecret
		m.logger.Info("reusing persisted oauth client", "server", serverName, "client_id", disc.ClientID)
	} else if asMeta.RegistrationEndpoint != "" {
		// Must match HandleConnect. Cloudflare rejects the code exchange when
		// the registered redirect URI and the authorize redirect URI differ.
		callbackURL := fmt.Sprintf("%s/oauth/callback", m.publicURL)
		dcrPayload := map[string]any{
			"client_name":    "mcp-search-proxy",
			"redirect_uris":  []string{callbackURL},
			"grant_types":    []string{"authorization_code", "refresh_token"},
			"response_types": []string{"code"},
		}
		dcrBody, _ := json.Marshal(dcrPayload)
		dcrReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, asMeta.RegistrationEndpoint, strings.NewReader(string(dcrBody)))
		dcrReq.Header.Set("Content-Type", "application/json")
		dcrReq.Header.Set("Accept", "application/json")

		if dcrResp, dcrErr := m.client.Do(dcrReq); dcrErr == nil && (dcrResp.StatusCode == http.StatusOK || dcrResp.StatusCode == http.StatusCreated) {
			var dcrResult dynamicClientRegistrationResponse
			if err := json.NewDecoder(dcrResp.Body).Decode(&dcrResult); err == nil && dcrResult.ClientID != "" {
				disc.ClientID = dcrResult.ClientID
				disc.ClientSecret = dcrResult.ClientSecret
				m.logger.Info("dynamically registered oauth client with upstream AS", "server", serverName, "client_id", disc.ClientID)
			}
			dcrResp.Body.Close()
		}
	}
	m.rememberClient(serverName, disc)

	m.discoveredMu.Lock()
	m.discovered[serverName] = disc
	m.discoveredMu.Unlock()

	return disc, nil
}

func (m *OAuthManager) getEffectiveOAuthConfig(ctx context.Context, serverName string) (*OAuthServerConfig, error) {
	m.statesMu.Lock()
	srv, ok := m.servers[serverName]
	m.statesMu.Unlock()

	// If explicit OAuth2 config is present and complete, use it
	if ok && srv.OAuth2 != nil && srv.OAuth2.AuthURL != "" && srv.OAuth2.TokenURL != "" {
		return srv.OAuth2, nil
	}

	var discovered *OAuthServerConfig
	m.discoveredMu.RLock()
	disc, hasDisc := m.discovered[serverName]
	m.discoveredMu.RUnlock()
	if hasDisc && disc != nil && disc.AuthURL != "" && disc.TokenURL != "" {
		discovered = &OAuthServerConfig{
			ClientID:     disc.ClientID,
			ClientSecret: disc.ClientSecret,
			AuthURL:      disc.AuthURL,
			TokenURL:     disc.TokenURL,
			Scopes:       disc.Scopes,
		}
	} else if ok && srv.GetURL() != "" {
		found, err := m.DiscoverUpstreamOAuth(ctx, serverName, srv.GetURL(), "")
		if err == nil && found != nil {
			discovered = &OAuthServerConfig{
				ClientID:     found.ClientID,
				ClientSecret: found.ClientSecret,
				AuthURL:      found.AuthURL,
				TokenURL:     found.TokenURL,
				Scopes:       found.Scopes,
			}
		}
	}
	if discovered == nil {
		return nil, fmt.Errorf("server %q has no oauth configuration and discovery failed", serverName)
	}
	// GitHub and similar providers publish endpoints but do not register a
	// client. Keep the discovered URLs and use the client saved on the server.
	if ok && srv.OAuth2 != nil {
		if srv.OAuth2.ClientID != "" {
			discovered.ClientID = srv.OAuth2.ClientID
		}
		if srv.OAuth2.ClientSecret != "" {
			discovered.ClientSecret = srv.OAuth2.ClientSecret
		}
		if len(srv.OAuth2.Scopes) > 0 {
			discovered.Scopes = srv.OAuth2.Scopes
		}
	}
	return discovered, nil
}

// IsOAuthRequired returns true if the server is configured with or discovered to require OAuth.
func (m *OAuthManager) IsOAuthRequired(serverName string) bool {
	m.statesMu.Lock()
	srv, ok := m.servers[serverName]
	m.statesMu.Unlock()

	if ok && (srv.AuthType == "oauth2_pkce_per_user" || (srv.OAuth2 != nil && srv.OAuth2.AuthURL != "")) {
		return true
	}

	m.discoveredMu.RLock()
	defer m.discoveredMu.RUnlock()
	_, found := m.discovered[serverName]
	return found
}

// GetConnectURL returns the browser authorization URL for a given server and caller.
func (m *OAuthManager) GetConnectURL(serverName, caller string) string {
	return fmt.Sprintf("%s/oauth/connect/%s?caller=%s", m.publicURL, url.PathEscape(serverName), url.QueryEscape(caller))
}

// HandleConnect initiates the upstream OAuth PKCE flow by redirecting the user's browser to the AS.
func (m *OAuthManager) HandleConnect(w http.ResponseWriter, r *http.Request) {
	serverName := strings.TrimPrefix(r.URL.Path, "/oauth/connect/")
	serverName = strings.Trim(serverName, "/")
	if serverName == "" {
		http.Error(w, "Missing server name in URL path (e.g. /oauth/connect/{server})", http.StatusBadRequest)
		return
	}

	caller := r.URL.Query().Get("caller")
	if caller == "" {
		http.Error(w, "Missing 'caller' query parameter (e.g. ?caller=alice)", http.StatusBadRequest)
		return
	}
	returnTo := safeReturnPath(r.URL.Query().Get("return_to"))

	ctx := r.Context()
	oauthCfg, err := m.getEffectiveOAuthConfig(ctx, serverName)
	if err != nil || oauthCfg.AuthURL == "" {
		http.Error(w, fmt.Sprintf("OAuth configuration for server %q not found or missing auth_url: %v", serverName, err), http.StatusBadRequest)
		return
	}

	clientID := oauthCfg.ClientID
	if clientID != "" && m.secretMgr != nil {
		if resolved, err := m.secretMgr.ResolveTemplate(ctx, clientID); err == nil && resolved != "" {
			clientID = resolved
		}
	}
	if clientID == "" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprintf(w, `<!DOCTYPE html><html><head><meta charset="utf-8"><title>OAuth client required</title></head><body>
<p>%s needs an OAuth client before it can sign in. This provider does not register one automatically.</p>
<p>Create an OAuth app whose callback URL is <code>%s/oauth/callback</code>, save the client ID and client secret on this server, then connect again.</p>
<p><a href="/admin">Back to servers</a></p>
</body></html>`, htmlEscape(serverName), htmlEscape(m.publicURL))
		return
	}

	stateNonce := generateRandomString(32)
	verifier := generateRandomString(43)
	challenge := pkceChallenge(verifier)

	callbackURL := fmt.Sprintf("%s/oauth/callback", m.publicURL)

	m.statesMu.Lock()
	m.states[stateNonce] = oauthState{
		State:        stateNonce,
		Caller:       caller,
		Server:       serverName,
		CodeVerifier: verifier,
		RedirectURI:  callbackURL,
		ReturnTo:     returnTo,
		CreatedAt:    time.Now(),
	}
	m.statesMu.Unlock()

	authURL, err := url.Parse(oauthCfg.AuthURL)
	if err != nil {
		http.Error(w, "Invalid auth_url for server", http.StatusInternalServerError)
		return
	}

	q := authURL.Query()
	q.Set("response_type", "code")
	if clientID != "" {
		q.Set("client_id", clientID)
	}
	q.Set("redirect_uri", callbackURL)
	q.Set("state", stateNonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	if len(oauthCfg.Scopes) > 0 {
		q.Set("scope", strings.Join(oauthCfg.Scopes, " "))
	}
	if strings.Contains(oauthCfg.AuthURL, "google") {
		q.Set("access_type", "offline")
		q.Set("prompt", "consent")
	}
	authURL.RawQuery = q.Encode()

	m.logger.Info("redirecting user to upstream oauth provider", "server", serverName, "caller", caller, "url", authURL.String())
	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

// HandleCallback processes the upstream OAuth redirect, exchanges the code, and saves the tokens.
func (m *OAuthManager) HandleCallback(w http.ResponseWriter, r *http.Request) {
	// /oauth/callback has no server segment. TrimPrefix only strips when the
	// slash after "callback" is present, so the bare path must be handled too.
	serverName := strings.TrimPrefix(r.URL.Path, "/oauth/callback")
	serverName = strings.Trim(serverName, "/")
	if serverName == "" {
		serverName = r.URL.Query().Get("server")
	}

	if errStr := r.URL.Query().Get("error"); errStr != "" {
		desc := r.URL.Query().Get("error_description")
		http.Error(w, fmt.Sprintf("OAuth error from provider: %s (%s)", errStr, desc), http.StatusBadRequest)
		return
	}

	code := r.URL.Query().Get("code")
	stateNonce := r.URL.Query().Get("state")
	if code == "" || stateNonce == "" {
		http.Error(w, "Missing 'code' or 'state' parameter in callback", http.StatusBadRequest)
		return
	}

	m.statesMu.Lock()
	st, exists := m.states[stateNonce]
	if exists {
		delete(m.states, stateNonce)
	}
	m.statesMu.Unlock()

	if !exists {
		http.Error(w, "Invalid or expired OAuth state parameter (CSRF protection)", http.StatusForbidden)
		return
	}
	if serverName != "" && st.Server != serverName {
		m.logger.Warn("oauth callback server mismatch", "path", r.URL.Path, "path_server", serverName, "state_server", st.Server)
		http.Error(w, "State parameter does not match requested server", http.StatusForbidden)
		return
	}
	serverName = st.Server
	m.logger.Info("oauth callback received", "server", serverName, "user", st.Caller)

	ctx := r.Context()
	oauthCfg, err := m.getEffectiveOAuthConfig(ctx, serverName)
	if err != nil || oauthCfg.TokenURL == "" {
		http.Error(w, fmt.Sprintf("OAuth configuration for server %q not found: %v", serverName, err), http.StatusInternalServerError)
		return
	}

	clientID := oauthCfg.ClientID
	if clientID != "" {
		if resolved, err := m.secretMgr.ResolveTemplate(ctx, clientID); err == nil && resolved != "" {
			clientID = resolved
		}
	}
	clientSecret := oauthCfg.ClientSecret
	if clientSecret != "" {
		if resolved, err := m.secretMgr.ResolveTemplate(ctx, clientSecret); err == nil && resolved != "" {
			clientSecret = resolved
		}
	}

	callbackURL := st.RedirectURI
	if callbackURL == "" {
		callbackURL = fmt.Sprintf("%s/oauth/callback", m.publicURL)
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", callbackURL)
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}
	form.Set("code_verifier", st.CodeVerifier)

	if clientID == "" {
		m.logger.Warn("oauth callback missing client id", "server", serverName, "user", st.Caller)
		http.Error(w, "OAuth client id is missing, so the sign-in cannot be finished. Save the client id and secret, then connect again.", http.StatusBadRequest)
		return
	}

	resp, err := m.postOAuthForm(ctx, oauthCfg.TokenURL, form)
	if err != nil {
		if connectionRefused(err) {
			m.statesMu.Lock()
			m.states[stateNonce] = st
			m.statesMu.Unlock()
		}
		m.logger.Warn("oauth token exchange failed", "server", serverName, "user", st.Caller, "err", err)
		// 502 is replaced by Cloudflare's own error page, which hides this message.
		http.Error(w, fmt.Sprintf("Exchanging code with token endpoint failed: %v", err), http.StatusBadRequest)
		return
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		m.logger.Warn("oauth token endpoint rejected the code", "server", serverName, "user", st.Caller, "status", resp.StatusCode)
		http.Error(w, fmt.Sprintf("Token endpoint returned HTTP %d: %s", resp.StatusCode, string(respBody)), http.StatusBadRequest)
		return
	}

	var tokenResp oauthTokenResponse
	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		// Some older OAuth servers return form-encoded bodies instead of JSON
		if vals, pErr := url.ParseQuery(string(respBody)); pErr == nil && vals.Get("access_token") != "" {
			tokenResp.AccessToken = vals.Get("access_token")
			tokenResp.RefreshToken = vals.Get("refresh_token")
			tokenResp.TokenType = vals.Get("token_type")
		} else {
			http.Error(w, "Failed to parse token response", http.StatusInternalServerError)
			return
		}
	}

	if tokenResp.AccessToken == "" {
		http.Error(w, fmt.Sprintf("Token endpoint did not return an access_token: %s", string(respBody)), http.StatusBadRequest)
		return
	}

	var expiry time.Time
	if tokenResp.ExpiresIn > 0 {
		expiry = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	}

	var scopes []string
	if tokenResp.Scope != "" {
		scopes = strings.Fields(tokenResp.Scope)
	} else if oauthCfg != nil {
		scopes = oauthCfg.Scopes
	}

	tokenSet := &TokenSet{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		TokenType:    tokenResp.TokenType,
		ExpiresAt:    expiry,
		Scopes:       scopes,
		UpdatedAt:    time.Now(),
	}

	if err := m.store.Put(ctx, st.Caller, st.Server, tokenSet); err != nil {
		http.Error(w, fmt.Sprintf("Failed to save tokens into vault: %v", err), http.StatusInternalServerError)
		return
	}

	m.logger.Info("successfully stored oauth tokens for user and server", "user", st.Caller, "server", st.Server)
	if m.OnAuthorized != nil {
		go m.OnAuthorized(st.Server, st.Caller)
	}

	if back := safeReturnPath(st.ReturnTo); back != "" {
		sep := "?"
		if strings.Contains(back, "?") {
			sep = "&"
		}
		http.Redirect(w, r, back+sep+"connected="+url.QueryEscape(serverName), http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>Connected to %s</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; display: flex; align-items: center; justify-content: center; height: 100vh; margin: 0; }
    .card { background: #1e293b; padding: 2.5rem; border-radius: 12px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); text-align: center; max-width: 420px; }
    .icon { font-size: 3rem; margin-bottom: 1rem; }
    h1 { margin: 0 0 0.5rem 0; font-size: 1.5rem; color: #38bdf8; }
    p { color: #94a3b8; line-height: 1.5; margin-bottom: 1.5rem; }
    .btn { display: inline-block; background: #2563eb; color: #fff; padding: 0.6rem 1.2rem; border-radius: 6px; text-decoration: none; font-weight: 500; }
  </style>
</head>
<body>
  <div class="card">
    <div class="icon">✅</div>
    <h1>Successfully Connected!</h1>
    <p>Your account (<strong>%s</strong>) is now linked to <strong>%s</strong>. You may close this tab and continue in your AI assistant.</p>
  </div>
</body>
</html>`, htmlEscape(serverName), htmlEscape(st.Caller), htmlEscape(serverName))
}

// RefreshToken silently refreshes an expired access token using the stored refresh token.
func (m *OAuthManager) RefreshToken(ctx context.Context, user, serverName string) (*TokenSet, error) {
	current, err := m.store.Get(ctx, user, serverName)
	if err != nil {
		return nil, fmt.Errorf("getting token for refresh: %w", err)
	}

	if current.RefreshToken == "" {
		return nil, fmt.Errorf("server %q for user %q has no refresh_token; user must re-authenticate", serverName, user)
	}

	oauthCfg, err := m.getEffectiveOAuthConfig(ctx, serverName)
	if err != nil || oauthCfg.TokenURL == "" {
		return nil, fmt.Errorf("server %q is not configured with an oauth2 token_url: %w", serverName, err)
	}

	clientID := oauthCfg.ClientID
	if clientID != "" {
		if resolved, err := m.secretMgr.ResolveTemplate(ctx, clientID); err == nil && resolved != "" {
			clientID = resolved
		}
	}
	clientSecret := oauthCfg.ClientSecret
	if clientSecret != "" {
		if resolved, err := m.secretMgr.ResolveTemplate(ctx, clientSecret); err == nil && resolved != "" {
			clientSecret = resolved
		}
	}

	form := url.Values{}
	form.Set("grant_type", "refresh_token")
	form.Set("refresh_token", current.RefreshToken)
	if clientID != "" {
		form.Set("client_id", clientID)
	}
	if clientSecret != "" {
		form.Set("client_secret", clientSecret)
	}

	resp, err := m.postOAuthForm(ctx, oauthCfg.TokenURL, form)
	if err != nil {
		return nil, fmt.Errorf("refresh request failed: %w", err)
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("refresh endpoint returned HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var tokenResp oauthTokenResponse
	if err := json.Unmarshal(respBody, &tokenResp); err != nil {
		return nil, fmt.Errorf("parsing refresh response: %w", err)
	}

	if tokenResp.AccessToken == "" {
		return nil, fmt.Errorf("refresh endpoint returned no access_token: %s", string(respBody))
	}

	// Preserve refresh token if provider did not issue a new one
	if tokenResp.RefreshToken != "" {
		current.RefreshToken = tokenResp.RefreshToken
	}
	current.AccessToken = tokenResp.AccessToken
	if tokenResp.TokenType != "" {
		current.TokenType = tokenResp.TokenType
	}
	if tokenResp.ExpiresIn > 0 {
		current.ExpiresAt = time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second)
	}
	current.UpdatedAt = time.Now()

	if err := m.store.Put(ctx, user, serverName, current); err != nil {
		return nil, fmt.Errorf("saving refreshed token: %w", err)
	}

	m.logger.Info("silently refreshed oauth token", "user", user, "server", serverName, "expires_at", current.ExpiresAt)
	return current, nil
}

// HandleStatus returns connected integrations for a user.
func (m *OAuthManager) HandleStatus(w http.ResponseWriter, r *http.Request) {
	caller := r.URL.Query().Get("user")
	if caller == "" {
		caller = r.URL.Query().Get("caller")
	}
	if caller == "" {
		caller = "default"
	}

	connections, err := m.store.ListConnections(r.Context(), caller)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to list connections: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user":        caller,
		"connections": connections,
	})
}

// HandleDisconnect removes stored tokens for a user and server.
func (m *OAuthManager) HandleDisconnect(w http.ResponseWriter, r *http.Request) {
	serverName := strings.TrimPrefix(r.URL.Path, "/oauth/disconnect/")
	serverName = strings.Trim(serverName, "/")
	if serverName == "" {
		serverName = r.URL.Query().Get("server")
	}

	caller := r.URL.Query().Get("user")
	if caller == "" {
		caller = "default"
	}

	if err := m.store.Delete(r.Context(), caller, serverName); err != nil {
		http.Error(w, fmt.Sprintf("Failed to disconnect: %v", err), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "disconnected",
		"server": serverName,
		"user":   caller,
	})
}

// postOAuthForm posts a token request and retries when the connection never
// opened. A refused dial means the authorization code was not sent, so the
// same code can be posted again.
func (m *OAuthManager) postOAuthForm(ctx context.Context, tokenURL string, form url.Values) (*http.Response, error) {
	var last error
	for attempt := 0; attempt < 4; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Accept", "application/json")
		resp, err := m.client.Do(req)
		if err == nil {
			return resp, nil
		}
		last = err
		if !connectionRefused(err) || attempt == 3 {
			break
		}
		m.logger.Warn("oauth token endpoint refused the connection, retrying", "attempt", attempt+1, "err", err)
		timer := time.NewTimer(time.Duration(attempt+1) * 400 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, last
}

func connectionRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func htmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}
