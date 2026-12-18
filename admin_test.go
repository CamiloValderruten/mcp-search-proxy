package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSafeReturnPath(t *testing.T) {
	if safeReturnPath("/admin") != "/admin" {
		t.Fatal("local path")
	}
	// Cursor and Grok send this back through Google login. It is longer than
	// 256 characters and the query contains the client's callback scheme.
	back := "/oauth/authorize?response_type=code&client_id=mcp_3a1db4f354bf0a2994c397a17efd0018&redirect_uri=cursor%3A%2F%2Fanysphere.cursor-mcp%2Foauth%2Fcallback&code_challenge=" + strings.Repeat("a", 43) + "&code_challenge_method=S256&state=" + strings.Repeat("b", 32)
	if len(back) <= 256 {
		t.Fatal("fixture no longer covers the old limit")
	}
	if safeReturnPath(back) != back {
		t.Fatal("dropped oauth authorize return")
	}
	raw := "/oauth/authorize?redirect_uri=https://grok.com/connectors-oauth-exchange-code/"
	if safeReturnPath(raw) != raw {
		t.Fatal("dropped callback inside the query")
	}
	for _, bad := range []string{"https://evil.test", "//evil.test", "/\\evil", "", "http://x", "/%2f%2fevil.test"} {
		if safeReturnPath(bad) != "" {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestSecretRoundTripAndSlug(t *testing.T) {
	prev := ServerConfig{
		Command: "npx",
		Env:     map[string]string{"API_TOKEN": "op://vault/item", "VISIBLE": "plain"},
		Headers: map[string]string{"Authorization": "Bearer real"},
		OAuth2:  &OAuthServerConfig{ClientID: "id", ClientSecret: "super"},
	}
	shown := redactServer(prev)
	if shown.Env["API_TOKEN"] != redacted || shown.Env["VISIBLE"] != "plain" {
		t.Fatalf("env redact: %#v", shown.Env)
	}
	if shown.Headers["Authorization"] != redacted || shown.OAuth2.ClientSecret != redacted {
		t.Fatal("header or oauth secret leaked")
	}
	next := shown
	next.Description = "updated"
	next.Env["NEW"] = "value"
	merged := mergeServer(prev, next)
	if merged.Env["API_TOKEN"] != "op://vault/item" || merged.Env["VISIBLE"] != "plain" || merged.Env["NEW"] != "value" {
		t.Fatalf("env merge: %#v", merged.Env)
	}
	if merged.Headers["Authorization"] != "Bearer real" || merged.OAuth2.ClientSecret != "super" {
		t.Fatal("secret was overwritten")
	}
	if slugServerName("io.github.foo/brave-search") != "brave-search" {
		t.Fatal(slugServerName("io.github.foo/brave-search"))
	}
	cmd, args := packageCommand(regPkg{
		RegistryType: "npm",
		Identifier:   "@scope/server",
		Version:      "1.2.3",
		RuntimeHint:  "npx",
		RuntimeArguments: []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		}{{Type: "positional", Value: "-y"}},
	})
	if cmd != "npx" || strings.Join(args, " ") != "-y @scope/server@1.2.3" {
		t.Fatalf("package command: %s %v", cmd, args)
	}
}

func TestAdminCRUDAndCatalog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := []byte(`{
  "settings": {"publicUrl": "https://mcp.example"},
  "mcpServers": {
    "home": {
      "url": "http://127.0.0.1:9/mcp",
      "description": "house",
      "env": {"API_TOKEN": "op://secret"},
      "headers": {"Authorization": "Bearer real"}
    },
    "untouched": {"command": "echo", "args": ["hi"], "notes": "keep-me"}
  }
}
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxy := NewProxy(logger, 0)
	proxy.mu.Lock()
	proxy.identities = map[string]IdentityConfig{
		"alice": {Emails: []string{"alice@example.com"}},
	}
	proxy.serverConfigs["home"] = ServerConfig{URL: "http://127.0.0.1:9/mcp", Description: "house"}
	proxy.serverDescs["home"] = "house"
	proxy.mu.Unlock()

	auth := &GoogleAuthHandler{
		cfg:       &GoogleAuthConfig{},
		proxy:     proxy,
		sessions:  map[string]string{"good": "alice@example.com", "bad": "stranger@example.com"},
		publicURL: "https://mcp.example",
	}
	admin := NewAdmin(proxy, auth, path, logger)
	admin.reload = func(context.Context, *Config) error { return nil }

	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "search=files") {
			t.Errorf("query %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"servers": []any{map[string]any{"server": map[string]any{
				"name":        "io.modelcontextprotocol/filesystem",
				"description": "files",
				"version":     "1.0.0",
				"packages": []any{map[string]any{
					"registryType": "npm",
					"identifier":   "@modelcontextprotocol/server-filesystem",
					"version":      "1.0.0",
					"runtimeHint":  "npx",
					"transport":    map[string]string{"type": "stdio"},
					"environmentVariables": []any{map[string]any{
						"name": "ROOT", "description": "root path", "isRequired": true,
					}},
				}},
			}}},
		})
	}))
	defer registry.Close()
	admin.registryBase = registry.URL
	admin.client = registry.Client()

	mux := http.NewServeMux()
	admin.Register(mux)

	anon := httptest.NewRequest(http.MethodGet, "/admin/api/servers", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, anon)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("anon %d", rec.Code)
	}

	bad := httptest.NewRequest(http.MethodGet, "/admin/api/session", nil)
	bad.AddCookie(&http.Cookie{Name: "mcp_session", Value: "bad"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, bad)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("stranger %d %s", rec.Code, rec.Body.String())
	}

	listReq := httptest.NewRequest(http.MethodGet, "/admin/api/servers", nil)
	listReq.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, listReq)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), redacted) || strings.Contains(rec.Body.String(), "op://secret") {
		t.Fatalf("list leaked or failed: %d %s", rec.Code, rec.Body.String())
	}

	body := `{"description":"house","url":"http://127.0.0.1:9/mcp","env":{"API_TOKEN":"` + redacted + `","VISIBLE":"yes"},"headers":{"Authorization":"` + redacted + `"}}`
	put := httptest.NewRequest(http.MethodPut, "/admin/api/servers/home", strings.NewReader(body))
	put.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, put)
	if rec.Code != http.StatusOK {
		t.Fatalf("put %d %s", rec.Code, rec.Body.String())
	}
	saved, _ := os.ReadFile(path)
	if !strings.Contains(string(saved), "op://secret") || !strings.Contains(string(saved), "Bearer real") || !strings.Contains(string(saved), "https://mcp.example") {
		t.Fatalf("disk lost a secret or setting: %s", saved)
	}
	if strings.Contains(string(saved), redacted) {
		t.Fatalf("sentinel written to disk: %s", saved)
	}
	if !strings.Contains(string(saved), `"notes": "keep-me"`) {
		t.Fatalf("untouched server was rewritten: %s", saved)
	}

	create := httptest.NewRequest(http.MethodPut, "/admin/api/servers/files?create=1", strings.NewReader(`{"command":"npx","args":["-y","pkg"]}`))
	create.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}

	dup := httptest.NewRequest(http.MethodPut, "/admin/api/servers/home?create=1", strings.NewReader(`{"url":"http://127.0.0.1:9/mcp"}`))
	dup.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, dup)
	if rec.Code != http.StatusConflict {
		t.Fatalf("dup %d", rec.Code)
	}

	cat := httptest.NewRequest(http.MethodGet, "/admin/api/catalog?q=files", nil)
	cat.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, cat)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "@modelcontextprotocol/server-filesystem@1.0.0") || !strings.Contains(rec.Body.String(), `"suggested_name":"filesystem"`) {
		t.Fatalf("catalog %d %s", rec.Code, rec.Body.String())
	}

	page := httptest.NewRequest(http.MethodGet, "/admin", nil)
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, page)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Sign in with Google") {
		t.Fatalf("page %d", rec.Code)
	}

	dropExtra := httptest.NewRequest(http.MethodDelete, "/admin/api/servers/untouched", nil)
	dropExtra.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, dropExtra)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete untouched %d %s", rec.Code, rec.Body.String())
	}

	del := httptest.NewRequest(http.MethodDelete, "/admin/api/servers/files", nil)
	del.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, del)
	if rec.Code != http.StatusOK {
		t.Fatalf("delete %d %s", rec.Code, rec.Body.String())
	}
	last := httptest.NewRequest(http.MethodDelete, "/admin/api/servers/home", nil)
	last.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, last)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("last delete %d %s", rec.Code, rec.Body.String())
	}
}

func TestAdminHidesServersOutsideAllowList(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	original := []byte(`{
  "identities": {
    "alice": {"emails":["alice@example.com"],"token":"alice-token","allowed_servers":["home"]},
    "bob": {"emails":["bob@example.com"],"token":"bob-token","allowed_servers":["bob-mail"]}
  },
  "mcpServers": {
    "home": {"url":"http://127.0.0.1:9/mcp"},
    "bob-mail": {"command":"npx","env":{"GMAIL_OAUTH_PATH":"secret-path"}}
  }
}
`)
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	proxy := NewProxy(logger, 0)
	proxy.mu.Lock()
	proxy.identities = map[string]IdentityConfig{
		"alice": {Emails: []string{"alice@example.com"}, AllowedServers: []string{"home"}},
	}
	proxy.mu.Unlock()
	auth := &GoogleAuthHandler{
		cfg:      &GoogleAuthConfig{},
		proxy:    proxy,
		sessions: map[string]string{"good": "alice@example.com"},
	}
	admin := NewAdmin(proxy, auth, path, logger)
	admin.reload = func(context.Context, *Config) error { return nil }
	mux := http.NewServeMux()
	admin.Register(mux)

	list := httptest.NewRequest(http.MethodGet, "/admin/api/servers", nil)
	list.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, list)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "bob-mail") || strings.Contains(rec.Body.String(), "secret-path") {
		t.Fatalf("hidden server leaked: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"name":"home"`) && !strings.Contains(rec.Body.String(), `"name": "home"`) {
		t.Fatalf("visible server missing: %s", rec.Body.String())
	}

	put := httptest.NewRequest(http.MethodPut, "/admin/api/servers/bob-mail", strings.NewReader(`{"command":"npx"}`))
	put.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, put)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("put hidden %d %s", rec.Code, rec.Body.String())
	}
	del := httptest.NewRequest(http.MethodDelete, "/admin/api/servers/bob-mail", nil)
	del.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, del)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("delete hidden %d %s", rec.Code, rec.Body.String())
	}

	create := httptest.NewRequest(http.MethodPut, "/admin/api/servers/notes?create=1", strings.NewReader(`{"command":"echo"}`))
	create.AddCookie(&http.Cookie{Name: "mcp_session", Value: "good"})
	rec = httptest.NewRecorder()
	mux.ServeHTTP(rec, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create %d %s", rec.Code, rec.Body.String())
	}
	saved, _ := os.ReadFile(path)
	if !strings.Contains(string(saved), "secret-path") || !strings.Contains(string(saved), "bob-token") || !strings.Contains(string(saved), "alice-token") {
		t.Fatalf("grant rewrote a secret: %s", saved)
	}
	if !strings.Contains(string(saved), "notes") {
		t.Fatalf("new server was not granted: %s", saved)
	}
}
