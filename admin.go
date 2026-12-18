package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed admin.html
var adminPage []byte

// redacted is what the admin UI shows in place of a secret. Sending it back
// unchanged keeps the value already on disk.
const redacted = "••••"

var serverNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// Admin serves the signed-in page for editing upstream MCP servers.
type Admin struct {
	proxy      *Proxy
	auth       *GoogleAuthHandler
	configPath string
	logger     *slog.Logger
	client     *http.Client
	// registryBase is the public MCP registry. Tests point it at a local server.
	registryBase string

	// ponytail: one lock around the config file. Per-server writes if two people edit at once.
	mu     sync.Mutex
	reload func(ctx context.Context, cfg *Config) error
}

func NewAdmin(proxy *Proxy, auth *GoogleAuthHandler, configPath string, logger *slog.Logger) *Admin {
	if logger == nil {
		logger = slog.Default()
	}
	a := &Admin{
		proxy:      proxy,
		auth:       auth,
		configPath: configPath,
		logger:     logger,
		client:     &http.Client{Timeout: 15 * time.Second},
	}
	a.reload = func(ctx context.Context, cfg *Config) error {
		return proxy.ReloadConfig(ctx, cfg)
	}
	return a
}

func (a *Admin) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin", a.handlePage)
	mux.HandleFunc("GET /admin/", a.handlePage)
	mux.HandleFunc("GET /admin/api/session", a.handleSession)
	mux.HandleFunc("POST /admin/api/logout", a.handleLogout)
	mux.HandleFunc("GET /admin/api/servers", a.handleList)
	mux.HandleFunc("PUT /admin/api/servers/{name}", a.handlePut)
	mux.HandleFunc("DELETE /admin/api/servers/{name}", a.handleDelete)
	mux.HandleFunc("GET /admin/api/catalog", a.handleCatalog)
}

func (a *Admin) handlePage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(adminPage)
}

func (a *Admin) handleSession(w http.ResponseWriter, r *http.Request) {
	email, ok := a.require(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"email": email})
}

func (a *Admin) handleLogout(w http.ResponseWriter, r *http.Request) {
	if a.auth != nil {
		a.auth.ClearSession(w, r)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *Admin) handleList(w http.ResponseWriter, r *http.Request) {
	email, ok := a.require(w, r)
	if !ok {
		return
	}
	disk, err := loadDiskConfig(a.configPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	status := map[string]ServerInfo{}
	if a.proxy != nil {
		for _, info := range a.proxy.ListServers(r.Context()) {
			status[info.Name] = info
		}
	}
	ident, matched := a.viewer(email)
	names := make([]string, 0, len(disk.MCPServers))
	for name := range disk.MCPServers {
		if serverVisible(ident, matched, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	out := make([]adminServerView, 0, len(names))
	for _, name := range names {
		srv, err := decodeServer(disk.MCPServers[name])
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		view := adminServerView{Name: name, Status: "unknown", Config: redactServer(srv)}
		if info, ok := status[name]; ok {
			view.Status = info.Status
			view.ToolCount = info.ToolCount
			view.Error = info.Error
		}
		if oauthAccountRequired(srv) {
			caller := a.identityID(email)
			connected := a.proxy != nil && a.proxy.HasValidToken(r.Context(), caller, name)
			view.OAuth = &oauthAccountView{
				Required:   true,
				Connected:  connected,
				ConnectURL: "/oauth/connect/" + url.PathEscape(name) + "?caller=" + url.QueryEscape(caller) + "&return_to=/admin",
			}
		}
		out = append(out, view)
	}
	writeJSON(w, http.StatusOK, map[string]any{"servers": out})
}

type adminServerView struct {
	Name      string            `json:"name"`
	Status    string            `json:"status"`
	ToolCount int               `json:"tool_count"`
	Error     string            `json:"error,omitempty"`
	Config    ServerConfig      `json:"config"`
	OAuth     *oauthAccountView `json:"oauth,omitempty"`
}

type oauthAccountView struct {
	Required   bool   `json:"required"`
	Connected  bool   `json:"connected"`
	ConnectURL string `json:"connect_url,omitempty"`
}

func oauthAccountRequired(srv ServerConfig) bool {
	return srv.AuthType == "oauth2_pkce_per_user" || (srv.OAuth2 != nil && srv.OAuth2.AuthURL != "")
}

func (a *Admin) identityID(email string) string {
	if a.proxy == nil || email == "" {
		return email
	}
	a.proxy.mu.RLock()
	defer a.proxy.mu.RUnlock()
	for id, ident := range a.proxy.identities {
		if ident.MatchesEmail(id, email) {
			return id
		}
	}
	return email
}

func (a *Admin) handlePut(w http.ResponseWriter, r *http.Request) {
	email, ok := a.require(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	var next ServerConfig
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	if err := dec.Decode(&next); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid server json"})
		return
	}
	next, err := normalizeServer(next)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := validateServer(name, next); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	disk, err := loadDiskConfig(a.configPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	_, exists := disk.MCPServers[name]
	ident, matched := a.viewer(email)
	if exists && !serverVisible(ident, matched, name) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	if exists && r.URL.Query().Get("create") == "1" {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "a server with that name already exists"})
		return
	}
	prev, err := decodeServer(disk.MCPServers[name])
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	encoded, err := json.Marshal(mergeServer(prev, next))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	disk.MCPServers[name] = encoded
	if !exists {
		updated, err := grantServerAccess(disk.Identities, email, name)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		disk.Identities = updated
	}
	if err := a.saveAndReload(disk); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.logger.Info("admin saved upstream", "server", name, "by", email)
	writeJSON(w, http.StatusOK, map[string]any{"saved": true})
}

func (a *Admin) handleDelete(w http.ResponseWriter, r *http.Request) {
	email, ok := a.require(w, r)
	if !ok {
		return
	}
	name := r.PathValue("name")
	if !serverNameRE.MatchString(name) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unknown server"})
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	disk, err := loadDiskConfig(a.configPath)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	if _, exists := disk.MCPServers[name]; !exists {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	ident, matched := a.viewer(email)
	if !serverVisible(ident, matched, name) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "server not found"})
		return
	}
	if len(disk.MCPServers) <= 1 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "keep at least one server"})
		return
	}
	delete(disk.MCPServers, name)
	if err := a.saveAndReload(disk); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	a.logger.Info("admin removed upstream", "server", name, "by", email)
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

func (a *Admin) saveAndReload(disk diskConfig) error {
	if err := saveDiskConfig(a.configPath, disk); err != nil {
		return err
	}
	// LoadConfig is what the process uses: it expands ${ENV} before connecting.
	// The file itself still holds the unexpanded values.
	loaded, err := LoadConfig(a.configPath)
	if err != nil {
		return fmt.Errorf("saved, but reload failed: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	if err := a.reload(ctx, loaded); err != nil {
		return fmt.Errorf("saved, but reload failed: %w", err)
	}
	return nil
}

func (a *Admin) handleCatalog(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.require(w, r); !ok {
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len([]rune(q)) < 3 || len(q) > 80 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "search needs 3 to 80 characters"})
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, a.catalogURL(q), nil)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	resp, err := a.client.Do(req)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "registry request failed"})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode != http.StatusOK {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("registry returned HTTP %d", resp.StatusCode)})
		return
	}
	var list regList
	if err := json.Unmarshal(body, &list); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": "registry returned unexpected json"})
		return
	}
	results := make([]catalogHit, 0, len(list.Servers))
	for _, item := range list.Servers {
		if hit, ok := registryHit(item.Server); ok {
			results = append(results, hit)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (a *Admin) catalogURL(q string) string {
	base := a.registryBase
	if base == "" {
		base = "https://registry.modelcontextprotocol.io"
	}
	return strings.TrimRight(base, "/") + "/v0.1/servers?version=latest&limit=12&search=" + url.QueryEscape(q)
}

func (a *Admin) viewer(email string) (IdentityConfig, bool) {
	if a.proxy == nil || email == "" {
		return IdentityConfig{}, false
	}
	a.proxy.mu.RLock()
	defer a.proxy.mu.RUnlock()
	for id, ident := range a.proxy.identities {
		if !ident.MatchesEmail(id, email) {
			continue
		}
		ident.AllowedServers = append([]string(nil), ident.AllowedServers...)
		return ident, true
	}
	return IdentityConfig{}, false
}

func serverVisible(ident IdentityConfig, matched bool, name string) bool {
	if !matched || len(ident.AllowedServers) == 0 {
		return true
	}
	return slices.Contains(ident.AllowedServers, "*") || slices.Contains(ident.AllowedServers, name)
}

// grantServerAccess adds a newly created server to the caller's explicit allow
// list. Other identities are left as they were written on disk.
func grantServerAccess(identities json.RawMessage, email, server string) (json.RawMessage, error) {
	if len(identities) == 0 || email == "" {
		return identities, nil
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(identities, &all); err != nil {
		return nil, fmt.Errorf("parsing identities: %w", err)
	}
	changed := false
	for id, raw := range all {
		var ident IdentityConfig
		if err := json.Unmarshal(raw, &ident); err != nil {
			return nil, fmt.Errorf("parsing identity %s: %w", id, err)
		}
		if !ident.MatchesEmail(id, email) {
			continue
		}
		if len(ident.AllowedServers) == 0 || slices.Contains(ident.AllowedServers, "*") || slices.Contains(ident.AllowedServers, server) {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, fmt.Errorf("parsing identity %s: %w", id, err)
		}
		ident.AllowedServers = append(ident.AllowedServers, server)
		encoded, err := json.Marshal(ident.AllowedServers)
		if err != nil {
			return nil, err
		}
		fields["allowed_servers"] = encoded
		updated, err := json.Marshal(fields)
		if err != nil {
			return nil, err
		}
		all[id] = updated
		changed = true
	}
	if !changed {
		return identities, nil
	}
	return json.Marshal(all)
}

func (a *Admin) require(w http.ResponseWriter, r *http.Request) (string, bool) {
	if a.auth == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Google sign-in is not configured"})
		return "", false
	}
	email, ok := a.auth.AuthenticateRequest(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]string{
			"error": "sign in required",
			"login": "/auth/login?return_to=/admin",
		})
		return "", false
	}
	if !a.auth.IsAdminEmail(email) {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "this Google account cannot edit servers"})
		return "", false
	}
	return email, true
}

type diskConfig struct {
	Settings   json.RawMessage            `json:"settings,omitempty"`
	Embeddings json.RawMessage            `json:"embeddings,omitempty"`
	Identities json.RawMessage            `json:"identities,omitempty"`
	MCPServers map[string]json.RawMessage `json:"mcpServers"`
}

func decodeServer(raw json.RawMessage) (ServerConfig, error) {
	var srv ServerConfig
	if len(raw) == 0 {
		return srv, nil
	}
	if err := json.Unmarshal(raw, &srv); err != nil {
		return srv, fmt.Errorf("parsing server: %w", err)
	}
	return srv, nil
}

func loadDiskConfig(path string) (diskConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return diskConfig{}, fmt.Errorf("reading config: %w", err)
	}
	var cfg diskConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return diskConfig{}, fmt.Errorf("parsing config: %w", err)
	}
	if cfg.MCPServers == nil {
		cfg.MCPServers = map[string]json.RawMessage{}
	}
	return cfg, nil
}

func saveDiskConfig(path string, cfg diskConfig) error {
	if cfg.MCPServers == nil {
		cfg.MCPServers = map[string]json.RawMessage{}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func validateServer(name string, s ServerConfig) error {
	if !serverNameRE.MatchString(name) {
		return fmt.Errorf("name must be 1–64 letters, numbers, dashes, or underscores")
	}
	if strings.TrimSpace(s.Command) == "" && s.GetURL() == "" {
		return fmt.Errorf("set a command or a url")
	}
	if s.Timeout != "" {
		if _, err := time.ParseDuration(s.Timeout); err != nil {
			return fmt.Errorf("timeout: %w", err)
		}
	}
	if s.CacheTTL != "" {
		if _, err := time.ParseDuration(s.CacheTTL); err != nil {
			return fmt.Errorf("cache_ttl: %w", err)
		}
	}
	return nil
}

func normalizeServer(s ServerConfig) (ServerConfig, error) {
	s.Command = strings.TrimSpace(s.Command)
	s.URL = strings.TrimSpace(s.URL)
	s.ServerURL = strings.TrimSpace(s.ServerURL)
	s.Description = strings.TrimSpace(s.Description)
	s.Timeout = strings.TrimSpace(s.Timeout)
	s.CacheTTL = strings.TrimSpace(s.CacheTTL)
	s.AuthType = strings.TrimSpace(s.AuthType)
	if s.Command != "" && s.GetURL() != "" {
		return s, fmt.Errorf("pick a command or a url, not both")
	}
	s.Args = trimList(s.Args)
	s.AllowedTools = trimList(s.AllowedTools)
	s.BlockedTools = trimList(s.BlockedTools)
	s.Env = trimMap(s.Env)
	s.Headers = trimMap(s.Headers)
	if s.OAuth2 != nil {
		o := *s.OAuth2
		o.ClientID = strings.TrimSpace(o.ClientID)
		o.AuthURL = strings.TrimSpace(o.AuthURL)
		o.TokenURL = strings.TrimSpace(o.TokenURL)
		o.Scopes = trimList(o.Scopes)
		if o.ClientID == "" && o.ClientSecret == "" && o.AuthURL == "" && o.TokenURL == "" && len(o.Scopes) == 0 {
			s.OAuth2 = nil
		} else {
			s.OAuth2 = &o
		}
	}
	return s, nil
}

func trimList(in []string) []string {
	var out []string
	for _, item := range in {
		item = strings.TrimSpace(item)
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func trimMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func mergeServer(prev, next ServerConfig) ServerConfig {
	next.Env = mergeSecrets(prev.Env, next.Env)
	next.Headers = mergeSecrets(prev.Headers, next.Headers)
	if next.OAuth2 != nil && prev.OAuth2 != nil && next.OAuth2.ClientSecret == redacted {
		next.OAuth2.ClientSecret = prev.OAuth2.ClientSecret
	}
	return next
}

func mergeSecrets(prev, next map[string]string) map[string]string {
	if len(next) == 0 {
		return nil
	}
	out := make(map[string]string, len(next))
	for k, v := range next {
		if v == redacted {
			if prev != nil {
				v = prev[k]
			} else {
				v = ""
			}
		}
		out[k] = v
	}
	return out
}

func redactServer(s ServerConfig) ServerConfig {
	s.Env = redactMap(s.Env, false)
	s.Headers = redactMap(s.Headers, true)
	if s.OAuth2 != nil {
		cp := *s.OAuth2
		if cp.ClientSecret != "" {
			cp.ClientSecret = redacted
		}
		s.OAuth2 = &cp
	}
	return s
}

func redactMap(in map[string]string, all bool) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		if v != "" && (all || looksSecret(k, v)) {
			v = redacted
		}
		out[k] = v
	}
	return out
}

func looksSecret(key, value string) bool {
	k := strings.ToLower(key)
	for _, frag := range []string{"token", "secret", "password", "passwd", "credential", "api_key", "apikey", "private"} {
		if strings.Contains(k, frag) {
			return true
		}
	}
	low := strings.ToLower(strings.TrimSpace(value))
	return strings.HasPrefix(low, "bearer ") || strings.Contains(low, "op://") || strings.Contains(low, "env://")
}

type regList struct {
	Servers []struct {
		Server regServer `json:"server"`
	} `json:"servers"`
}

type regServer struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Version     string      `json:"version"`
	WebsiteURL  string      `json:"websiteUrl"`
	Packages    []regPkg    `json:"packages"`
	Remotes     []regRemote `json:"remotes"`
}

type regRemote struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type regPkg struct {
	RegistryType string `json:"registryType"`
	Identifier   string `json:"identifier"`
	Version      string `json:"version"`
	RuntimeHint  string `json:"runtimeHint"`
	Transport    struct {
		Type string `json:"type"`
	} `json:"transport"`
	RuntimeArguments []struct {
		Type  string `json:"type"`
		Value string `json:"value"`
	} `json:"runtimeArguments"`
	EnvironmentVariables []regEnv `json:"environmentVariables"`
}

type regEnv struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	IsRequired  bool   `json:"isRequired"`
	IsSecret    bool   `json:"isSecret"`
}

type catalogHit struct {
	RegistryName string       `json:"registry_name"`
	Suggested    string       `json:"suggested_name"`
	Description  string       `json:"description"`
	Version      string       `json:"version"`
	Website      string       `json:"website,omitempty"`
	Kind         string       `json:"kind"`
	Config       ServerConfig `json:"config"`
	Env          []regEnv     `json:"env,omitempty"`
}

func registryHit(sv regServer) (catalogHit, bool) {
	hit := catalogHit{
		RegistryName: sv.Name,
		Suggested:    slugServerName(sv.Name),
		Description:  sv.Description,
		Version:      sv.Version,
		Website:      sv.WebsiteURL,
	}
	for _, remote := range sv.Remotes {
		if !httpURL(remote.URL) {
			continue
		}
		hit.Kind = remote.Type
		if hit.Kind == "" {
			hit.Kind = "remote"
		}
		hit.Config = ServerConfig{Description: sv.Description, URL: remote.URL}
		return hit, true
	}
	if len(sv.Packages) == 0 {
		return hit, false
	}
	pkg := sv.Packages[0]
	cmd, args := packageCommand(pkg)
	if cmd == "" {
		return hit, false
	}
	hit.Kind = pkg.RegistryType
	if hit.Kind == "" {
		hit.Kind = pkg.Transport.Type
	}
	env := map[string]string{}
	for _, e := range pkg.EnvironmentVariables {
		if e.Name == "" {
			continue
		}
		env[e.Name] = ""
		hit.Env = append(hit.Env, e)
	}
	if len(env) == 0 {
		env = nil
	}
	hit.Config = ServerConfig{Description: sv.Description, Command: cmd, Args: args, Env: env}
	return hit, true
}

func packageCommand(p regPkg) (string, []string) {
	cmd := strings.TrimSpace(p.RuntimeHint)
	var args []string
	for _, arg := range p.RuntimeArguments {
		if arg.Value == "" {
			continue
		}
		if arg.Type == "" || arg.Type == "positional" {
			args = append(args, arg.Value)
		}
	}
	ref := packageRef(p)
	switch p.RegistryType {
	case "npm":
		if cmd == "" {
			cmd = "npx"
		}
		if cmd == "npx" && !slices.Contains(args, "-y") {
			args = append([]string{"-y"}, args...)
		}
	case "pypi":
		if cmd == "" {
			cmd = "uvx"
		}
	case "oci":
		if cmd == "" {
			cmd = "docker"
		}
		if len(args) == 0 {
			args = []string{"run", "-i", "--rm"}
		}
	default:
		if cmd == "" {
			cmd = "npx"
		}
	}
	if ref != "" && !slices.Contains(args, ref) && !slices.Contains(args, p.Identifier) {
		args = append(args, ref)
	}
	return cmd, args
}

func packageRef(p regPkg) string {
	id, ver := p.Identifier, p.Version
	if id == "" {
		return ""
	}
	if ver == "" {
		return id
	}
	switch p.RegistryType {
	case "npm":
		if strings.HasSuffix(id, "@"+ver) {
			return id
		}
		return id + "@" + ver
	case "pypi":
		if strings.Contains(id, "==") {
			return id
		}
		return id + "==" + ver
	case "oci":
		if strings.Contains(id, ":") {
			return id
		}
		return id + ":" + ver
	default:
		return id
	}
}

func slugServerName(registryName string) string {
	base := registryName
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(base) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.Trim(b.String(), "-")
	if len(s) > 48 {
		s = strings.Trim(s[:48], "-")
	}
	if s == "" {
		return "server"
	}
	return s
}

func httpURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	return (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
