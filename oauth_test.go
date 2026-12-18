package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	// Keep unit tests away from the real Cloudflare client file.
	_ = os.Setenv("MCP_OAUTH_CLIENTS_PATH", "-")
	os.Exit(m.Run())
}

func TestOAuthLifecycle(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tmpDir, err := os.MkdirTemp("", "oauth_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	vaultStore, err := NewEncryptedFileTokenStore(filepath.Join(tmpDir, "vault.enc"), "test-key-1234")
	if err != nil {
		t.Fatal(err)
	}

	secretMgr := NewSecretManager(1 * time.Minute)

	// Mock Upstream OAuth Server (e.g. mock GitHub / Google)
	var mockTokenReqs []string
	mockOAuthServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mockTokenReqs = append(mockTokenReqs, string(body))

		vals, _ := url.ParseQuery(string(body))
		grantType := vals.Get("grant_type")

		w.Header().Set("Content-Type", "application/json")
		if grantType == "authorization_code" {
			_ = json.NewEncoder(w).Encode(oauthTokenResponse{
				AccessToken:  "mock_access_token_abc",
				RefreshToken: "mock_refresh_token_xyz",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			})
		} else if grantType == "refresh_token" {
			_ = json.NewEncoder(w).Encode(oauthTokenResponse{
				AccessToken:  "mock_refreshed_access_token_def",
				RefreshToken: "mock_refresh_token_xyz",
				TokenType:    "Bearer",
				ExpiresIn:    3600,
			})
		} else {
			http.Error(w, "unsupported grant", http.StatusBadRequest)
		}
	}))
	defer mockOAuthServer.Close()

	servers := map[string]ServerConfig{
		"mock-service": {
			AuthType: "oauth2_pkce_per_user",
			OAuth2: &OAuthServerConfig{
				ClientID:     "client_id_123",
				ClientSecret: "client_secret_456",
				AuthURL:      mockOAuthServer.URL + "/auth",
				TokenURL:     mockOAuthServer.URL + "/token",
				Scopes:       []string{"read", "write"},
			},
		},
	}

	oauthMgr := NewOAuthManager(vaultStore, secretMgr, "http://localhost:8080", servers, logger)

	// 1. Test HandleConnect redirects to mock AuthURL with PKCE challenge & state
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/connect/mock-service?caller=alice", nil)
	oauthMgr.HandleConnect(rec, req)

	if rec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d: %s", rec.Code, rec.Body.String())
	}

	loc := rec.Header().Get("Location")
	parsedLoc, err := url.Parse(loc)
	if err != nil {
		t.Fatalf("invalid redirect location: %v", err)
	}

	stateNonce := parsedLoc.Query().Get("state")
	if stateNonce == "" {
		t.Fatal("missing state parameter in redirect")
	}
	if parsedLoc.Query().Get("code_challenge") == "" {
		t.Fatal("missing code_challenge in redirect")
	}

	// The authorize redirect uses /oauth/callback with no server suffix.
	// That path must resolve the server from the stored state.
	recBare := httptest.NewRecorder()
	reqBare := httptest.NewRequest(http.MethodGet, "/oauth/callback?code=test_code_123&state="+stateNonce, nil)
	oauthMgr.HandleCallback(recBare, reqBare)
	if recBare.Code != http.StatusOK {
		t.Fatalf("bare callback: expected 200 OK, got %d: %s", recBare.Code, recBare.Body.String())
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/oauth/connect/mock-service?caller=alice", nil)
	oauthMgr.HandleConnect(rec2, req2)
	parsed2, err := url.Parse(rec2.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid second redirect: %v", err)
	}
	stateNonce = parsed2.Query().Get("state")
	if stateNonce == "" {
		t.Fatal("missing state on second connect")
	}

	// 2. Test HandleCallback exchanges code and stores tokens
	recCb := httptest.NewRecorder()
	reqCb := httptest.NewRequest(http.MethodGet, "/oauth/callback/mock-service?code=test_code_123&state="+stateNonce, nil)
	oauthMgr.HandleCallback(recCb, reqCb)

	if recCb.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from callback, got %d: %s", recCb.Code, recCb.Body.String())
	}
	if !strings.Contains(recCb.Body.String(), "Successfully Connected!") {
		t.Fatalf("expected success HTML, got: %s", recCb.Body.String())
	}

	// Verify token in store
	token, err := vaultStore.Get(context.Background(), "alice", "mock-service")
	if err != nil {
		t.Fatalf("token not found in store: %v", err)
	}
	if token.AccessToken != "mock_access_token_abc" {
		t.Fatalf("expected 'mock_access_token_abc', got: %s", token.AccessToken)
	}

	// 3. Test RefreshToken silently refreshes the token
	refreshed, err := oauthMgr.RefreshToken(context.Background(), "alice", "mock-service")
	if err != nil {
		t.Fatalf("failed to refresh token: %v", err)
	}
	if refreshed.AccessToken != "mock_refreshed_access_token_def" {
		t.Fatalf("expected 'mock_refreshed_access_token_def', got: %s", refreshed.AccessToken)
	}

	// Verify updated in store
	tokenAfterRefresh, _ := vaultStore.Get(context.Background(), "alice", "mock-service")
	if tokenAfterRefresh.AccessToken != "mock_refreshed_access_token_def" {
		t.Fatalf("expected store to contain refreshed token, got: %s", tokenAfterRefresh.AccessToken)
	}
}

func TestDynamicUpstreamDiscovery(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tmpDir, err := os.MkdirTemp("", "oauth_disc_test_*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	vaultStore, _ := NewEncryptedFileTokenStore(filepath.Join(tmpDir, "vault.enc"), "key-1234")
	secretMgr := NewSecretManager(1 * time.Minute)

	// Mock Upstream Authorization Server (e.g. Okta / Keycloak)
	var mockAS *httptest.Server
	mockAS = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/oauth-authorization-server" {
			_ = json.NewEncoder(w).Encode(authServerMetadata{
				Issuer:                mockAS.URL,
				AuthorizationEndpoint: mockAS.URL + "/oauth2/authorize",
				TokenEndpoint:         mockAS.URL + "/oauth2/token",
				RegistrationEndpoint:  mockAS.URL + "/oauth2/register",
				ScopesSupported:       []string{"read", "write"},
			})
			return
		}
		if r.URL.Path == "/oauth2/register" {
			_ = json.NewEncoder(w).Encode(dynamicClientRegistrationResponse{
				ClientID:     "dyn_client_id_okta_999",
				ClientSecret: "dyn_client_secret_xyz",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockAS.Close()

	// Mock remote upstream MCP server.
	mockMCPServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/oauth-protected-resource" {
			_ = json.NewEncoder(w).Encode(protectedResourceMetadata{
				Resource:             "http://notes.internal/mcp",
				AuthorizationServers: []string{mockAS.URL},
				ScopesSupported:      []string{"openid", "profile", "notes:read"},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer mockMCPServer.Close()

	oauthMgr := NewOAuthManager(vaultStore, secretMgr, "http://localhost:8080", nil, logger)

	// Proactively discover OAuth without ANY manual config!
	disc, err := oauthMgr.DiscoverUpstreamOAuth(context.Background(), "notes", mockMCPServer.URL+"/mcp", "")
	if err != nil {
		t.Fatalf("dynamic discovery failed: %v", err)
	}

	if disc.AuthURL != mockAS.URL+"/oauth2/authorize" {
		t.Fatalf("unexpected AuthURL: %s", disc.AuthURL)
	}
	if disc.TokenURL != mockAS.URL+"/oauth2/token" {
		t.Fatalf("unexpected TokenURL: %s", disc.TokenURL)
	}
	if disc.ClientID != "dyn_client_id_okta_999" {
		t.Fatalf("expected dynamic registration client ID, got: %s", disc.ClientID)
	}
	if !oauthMgr.IsOAuthRequired("notes") {
		t.Fatal("expected IsOAuthRequired to return true for discovered server")
	}

	// Verify getEffectiveOAuthConfig uses the discovered config
	eff, err := oauthMgr.getEffectiveOAuthConfig(context.Background(), "notes")
	if err != nil || eff.AuthURL != mockAS.URL+"/oauth2/authorize" {
		t.Fatalf("effective oauth config resolution failed: %v", err)
	}
}

func TestOAuthUpdateServers(t *testing.T) {
	mgr := NewOAuthManager(nil, nil, "http://localhost", nil, slog.Default())
	servers := map[string]ServerConfig{"test-server": {AuthType: "oauth2_pkce_per_user"}}
	mgr.UpdateServers(servers)

	if len(mgr.servers) != 1 {
		t.Errorf("Expected 1 server, got %d", len(mgr.servers))
	}
	if mgr.servers["test-server"].AuthType != "oauth2_pkce_per_user" {
		t.Errorf("Expected oauth2_pkce_per_user")
	}
}

func TestOAuthHandleStatus(t *testing.T) {
	tmpDir, _ := os.MkdirTemp("", "oauth_status_test_*")
	defer os.RemoveAll(tmpDir)
	store, _ := NewEncryptedFileTokenStore(filepath.Join(tmpDir, "vault.enc"), "key-1234")
	_ = store.Put(context.Background(), "user1", "test-server", &TokenSet{AccessToken: "token"})

	servers := map[string]ServerConfig{"test-server": {AuthType: "oauth2_pkce_per_user"}}
	mgr := NewOAuthManager(store, nil, "http://localhost", servers, slog.Default())

	req := httptest.NewRequest(http.MethodGet, "/oauth/status?user=user1", nil)
	rec := httptest.NewRecorder()
	mgr.HandleStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected 200 OK, got %d", rec.Code)
	}
	var resp map[string]any
	_ = json.NewDecoder(rec.Body).Decode(&resp)
	conns, ok := resp["connections"].([]any)
	if !ok || len(conns) == 0 {
		t.Errorf("Expected connections array, got %v", resp)
	}
}

func TestOAuthHandleDisconnect(t *testing.T) {
	tmpDir, _ := os.MkdirTemp("", "oauth_disc_test_*")
	defer os.RemoveAll(tmpDir)
	store, _ := NewEncryptedFileTokenStore(filepath.Join(tmpDir, "vault.enc"), "key-1234")
	_ = store.Put(context.Background(), "user1", "test-server", &TokenSet{AccessToken: "token"})

	mgr := NewOAuthManager(store, nil, "http://localhost", nil, slog.Default())

	req := httptest.NewRequest(http.MethodPost, "/oauth/disconnect/test-server?user=user1", nil)
	rec := httptest.NewRecorder()
	mgr.HandleDisconnect(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected 200 OK, got %d", rec.Code)
	}

	_, err := store.Get(context.Background(), "user1", "test-server")
	if err == nil {
		t.Errorf("Expected error after deletion")
	}
}

func TestPersistedOAuthClientSkipsRegistration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oauth-clients.json")
	if err := os.WriteFile(path, []byte(`{"demo":{"client_id":"kept-client","client_secret":"sek"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MCP_OAUTH_CLIENTS_PATH", path)

	var registrations int
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "oauth-protected-resource"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorization_servers": []string{r.Host},
			})
		case strings.Contains(r.URL.Path, "oauth-authorization-server"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorization_endpoint": "https://auth.example/authorize",
				"token_endpoint":         "https://auth.example/token",
				"registration_endpoint":  "https://auth.example/register",
			})
		default:
			registrations++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "new-client"})
		}
	}))
	defer upstream.Close()

	// The metadata points at r.Host, which is not this test server. Point the
	// authorization server URL at the test server by serving both documents
	// from it and rewriting the advertised issuer via a custom client. Simpler:
	// the handler above is only reached if discovery calls this host.
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	mgr := NewOAuthManager(nil, nil, "https://mcp.example", nil, logger)
	mgr.client = upstream.Client()

	// Serve the authorization server on the same test server. Discovery reads
	// the issuer from the protected-resource document, so that document must
	// name this server.
	upstream.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(r.URL.Path, "oauth-protected-resource"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorization_servers": []string{upstream.URL},
			})
		case strings.Contains(r.URL.Path, "oauth-authorization-server"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorization_endpoint": upstream.URL + "/authorize",
				"token_endpoint":         upstream.URL + "/token",
				"registration_endpoint":  upstream.URL + "/register",
			})
		case strings.Contains(r.URL.Path, "/register"):
			registrations++
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"client_id": "new-client", "client_secret": "nope"})
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	})

	disc, err := mgr.DiscoverUpstreamOAuth(context.Background(), "demo", upstream.URL+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	if disc.ClientID != "kept-client" {
		t.Fatalf("client id %q", disc.ClientID)
	}
	if registrations != 0 {
		t.Fatalf("registered a new client %d times", registrations)
	}
	saved, _ := os.ReadFile(path)
	if !strings.Contains(string(saved), "kept-client") || strings.Contains(string(saved), "new-client") {
		t.Fatalf("client file changed: %s", saved)
	}
}

func TestOAuthCallbackReturnsToAdmin(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthTokenResponse{AccessToken: "tok", TokenType: "Bearer", ExpiresIn: 3600})
	}))
	defer tokenServer.Close()
	dir := t.TempDir()
	store, err := NewEncryptedFileTokenStore(filepath.Join(dir, "vault.enc"), "key")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewOAuthManager(store, NewSecretManager(time.Minute), "https://mcp.example", map[string]ServerConfig{
		"cloudflare": {
			AuthType: "oauth2_pkce_per_user",
			OAuth2: &OAuthServerConfig{
				ClientID: "cid",
				AuthURL:  "https://auth.example/authorize",
				TokenURL: tokenServer.URL,
			},
		},
	}, logger)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/oauth/connect/cloudflare?caller=alice&return_to=/admin", nil)
	mgr.HandleConnect(rec, req)
	if rec.Code != http.StatusFound {
		t.Fatalf("connect %d", rec.Code)
	}
	loc, _ := url.Parse(rec.Header().Get("Location"))
	state := loc.Query().Get("state")
	cb := httptest.NewRecorder()
	mgr.HandleCallback(cb, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=abc&state="+state, nil))
	if cb.Code != http.StatusFound || cb.Header().Get("Location") != "/admin?connected=cloudflare" {
		t.Fatalf("callback %d %s", cb.Code, cb.Header().Get("Location"))
	}
}

func TestCallbackTokenFailureIsVisible(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"error":"Not Found"}`, http.StatusNotFound)
	}))
	defer tokenServer.Close()
	store, err := NewEncryptedFileTokenStore(filepath.Join(t.TempDir(), "vault.enc"), "key")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewOAuthManager(store, NewSecretManager(time.Minute), "https://mcp.example", map[string]ServerConfig{
		"Github": {
			AuthType: "oauth2_pkce_per_user",
			OAuth2: &OAuthServerConfig{
				ClientID: "cid",
				AuthURL:  "https://github.com/login/oauth/authorize",
				TokenURL: tokenServer.URL,
			},
		},
	}, logger)
	rec := httptest.NewRecorder()
	mgr.HandleConnect(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect/Github?caller=alice", nil))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	cb := httptest.NewRecorder()
	mgr.HandleCallback(cb, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=abc&state="+loc.Query().Get("state"), nil))
	if cb.Code != http.StatusBadRequest {
		t.Fatalf("status %d body %s", cb.Code, cb.Body.String())
	}
	if !strings.Contains(cb.Body.String(), "HTTP 404") {
		t.Fatalf("body %s", cb.Body.String())
	}
}

func TestConnectWithoutClientIDDoesNotRedirect(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	var as *httptest.Server
	as = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(r.URL.Path, "oauth-authorization-server") || strings.Contains(r.URL.Path, "openid-configuration") {
			_ = json.NewEncoder(w).Encode(authServerMetadata{
				AuthorizationEndpoint: as.URL + "/authorize",
				TokenEndpoint:         as.URL + "/token",
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer as.Close()
	mcp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protectedResourceMetadata{
			AuthorizationServers: []string{as.URL},
			ScopesSupported:      []string{"repo"},
		})
	}))
	defer mcp.Close()

	mgr := NewOAuthManager(nil, nil, "https://mcp.example", map[string]ServerConfig{
		"Github": {URL: mcp.URL + "/mcp", AuthType: "oauth2_pkce_per_user"},
	}, logger)
	rec := httptest.NewRecorder()
	mgr.HandleConnect(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect/Github?caller=alice", nil))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Location") != "" {
		t.Fatalf("redirected to %s", rec.Header().Get("Location"))
	}
	if !strings.Contains(rec.Body.String(), "https://mcp.example/oauth/callback") {
		t.Fatalf("missing callback hint: %s", rec.Body.String())
	}

	mgr.UpdateServers(map[string]ServerConfig{
		"Github": {
			URL:      mcp.URL + "/mcp",
			AuthType: "oauth2_pkce_per_user",
			OAuth2:   &OAuthServerConfig{ClientID: "Iv1.example", ClientSecret: "secret"},
		},
	})
	rec = httptest.NewRecorder()
	mgr.HandleConnect(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect/Github?caller=alice", nil))
	if rec.Code != http.StatusFound {
		t.Fatalf("with client id status %d %s", rec.Code, rec.Body.String())
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || loc.Query().Get("client_id") != "Iv1.example" {
		t.Fatalf("client id missing from %s", rec.Header().Get("Location"))
	}
}

type refuseThenPass struct {
	left int
	next http.RoundTripper
}

func (r *refuseThenPass) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.left > 0 {
		r.left--
		return nil, &url.Error{
			Op:  "Post",
			URL: req.URL.String(),
			Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)},
		}
	}
	return r.next.RoundTrip(req)
}

func TestCallbackRetriesRefusedTokenDial(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthTokenResponse{AccessToken: "tok", TokenType: "Bearer", ExpiresIn: 3600})
	}))
	defer tokenServer.Close()
	store, err := NewEncryptedFileTokenStore(filepath.Join(t.TempDir(), "vault.enc"), "key")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewOAuthManager(store, NewSecretManager(time.Minute), "https://mcp.example", map[string]ServerConfig{
		"Github": {
			AuthType: "oauth2_pkce_per_user",
			OAuth2: &OAuthServerConfig{
				ClientID: "cid",
				AuthURL:  "https://github.com/login/oauth/authorize",
				TokenURL: tokenServer.URL,
			},
		},
	}, logger)
	mgr.client.Transport = &refuseThenPass{left: 1, next: http.DefaultTransport}

	rec := httptest.NewRecorder()
	mgr.HandleConnect(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect/Github?caller=alice", nil))
	loc, _ := url.Parse(rec.Header().Get("Location"))
	cb := httptest.NewRecorder()
	mgr.HandleCallback(cb, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=abc&state="+loc.Query().Get("state"), nil))
	if cb.Code != http.StatusOK || !strings.Contains(cb.Body.String(), "Successfully Connected") {
		t.Fatalf("callback %d %s", cb.Code, cb.Body.String())
	}
	tok, err := store.Get(context.Background(), "alice", "Github")
	if err != nil || tok.AccessToken != "tok" {
		t.Fatalf("token not stored: %v", err)
	}
}

func TestCallbackKeepsStateWhenTokenDialStaysRefused(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	tokenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(oauthTokenResponse{AccessToken: "tok", TokenType: "Bearer", ExpiresIn: 3600})
	}))
	defer tokenServer.Close()
	store, err := NewEncryptedFileTokenStore(filepath.Join(t.TempDir(), "vault.enc"), "key")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewOAuthManager(store, NewSecretManager(time.Minute), "https://mcp.example", map[string]ServerConfig{
		"Github": {
			AuthType: "oauth2_pkce_per_user",
			OAuth2: &OAuthServerConfig{
				ClientID: "cid",
				AuthURL:  "https://github.com/login/oauth/authorize",
				TokenURL: tokenServer.URL,
			},
		},
	}, logger)
	transport := &refuseThenPass{left: 4, next: http.DefaultTransport}
	mgr.client.Transport = transport

	rec := httptest.NewRecorder()
	mgr.HandleConnect(rec, httptest.NewRequest(http.MethodGet, "/oauth/connect/Github?caller=alice", nil))
	state := mustState(t, rec.Header().Get("Location"))
	cb := httptest.NewRecorder()
	mgr.HandleCallback(cb, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=abc&state="+state, nil))
	if cb.Code != http.StatusBadRequest {
		t.Fatalf("status %d %s", cb.Code, cb.Body.String())
	}
	transport.left = 0
	again := httptest.NewRecorder()
	mgr.HandleCallback(again, httptest.NewRequest(http.MethodGet, "/oauth/callback?code=abc&state="+state, nil))
	if again.Code != http.StatusOK || !strings.Contains(again.Body.String(), "Successfully Connected") {
		t.Fatalf("retry callback %d %s", again.Code, again.Body.String())
	}
}

func mustState(t *testing.T, location string) string {
	t.Helper()
	loc, err := url.Parse(location)
	if err != nil || loc.Query().Get("state") == "" {
		t.Fatalf("state missing from %s", location)
	}
	return loc.Query().Get("state")
}
