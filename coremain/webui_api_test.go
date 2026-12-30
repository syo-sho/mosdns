/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package coremain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/mlog"
)

func newTestWebuiAPI(t *testing.T) *webuiAPI {
	t.Helper()
	return &webuiAPI{
		cfg: WebUIConfig{
			Enable:           true,
			Listen:           DefaultWebUIListen,
			AllowWriteConfig: true,
			HistoryBackups:   3,
		},
		workDir: t.TempDir(),
	}
}

func decodeJSONBody(t *testing.T, w *httptest.ResponseRecorder, dst any) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), dst); err != nil {
		t.Fatalf("invalid JSON response: %v (body: %s)", err, w.Body.String())
	}
}

func TestSafeConfigPath(t *testing.T) {
	root := t.TempDir()
	tests := []struct {
		name    string
		rel     string
		wantErr bool
	}{
		{"simple", "config.yaml", false},
		{"nested", "rules/chn.txt", false},
		{"clean internal dotdot", "rules/../config.yaml", false},
		{"windows separators", `rules\chn.txt`, false},
		{"traverse out", "../outside.yaml", true},
		{"deep traverse", "a/b/../../../outside.yaml", true},
		{"windows traverse", `..\outside.yaml`, true},
		{"absolute unix", "/etc/passwd", true},
		{"absolute windows", `C:\Windows\win.ini`, true},
		{"drive relative", "C:secret.yaml", true},
		{"inside .git", ".git/config", true},
		{"nested .git", "rules/.git/config", true},
		{"empty", "", true},
		{"nul byte", "config\x00.yaml", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := safeConfigPath(root, tt.rel)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("safeConfigPath(%q) = %q, want error", tt.rel, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("safeConfigPath(%q) unexpected error: %v", tt.rel, err)
			}
			if !isWithinDir(root, got) {
				t.Fatalf("path %q escaped root %q", got, root)
			}
		})
	}
}

func TestSafeConfigPathSymlink(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	if _, err := safeConfigPath(root, filepath.Join("escape", "config.yaml")); err == nil {
		t.Fatal("expected symlink escape to be rejected")
	}
}

func TestAtomicWriteFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "config.yaml")
	versions := []string{"v1\n", "v2\n", "v3\n", "v4\n", "v5\n"}
	for i, v := range versions {
		if err := atomicWriteFile(path, []byte(v), 3); err != nil {
			t.Fatalf("write %d failed: %v", i+1, err)
		}
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != "v5\n" {
		t.Fatalf("current file = %q, err = %v", got, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("file mode = %v, want 0600", info.Mode().Perm())
		}
	}
	wantBackups := map[string]string{
		".bak.1": "v4\n",
		".bak.2": "v3\n",
		".bak.3": "v2\n",
	}
	for suffix, want := range wantBackups {
		data, err := os.ReadFile(path + suffix)
		if err != nil || string(data) != want {
			t.Fatalf("backup %s = %q, err = %v, want %q", suffix, data, err, want)
		}
	}
	if _, err := os.Stat(path + ".bak.4"); !os.IsNotExist(err) {
		t.Fatalf("oldest backup should have been pruned: err = %v", err)
	}
	if got := listBackups(path, 3); len(got) != 3 {
		t.Fatalf("listBackups() returned %d entries, want 3", len(got))
	}
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".mosdns-write-") {
			t.Fatalf("temp file leaked: %s", e.Name())
		}
	}
}

func TestAtomicWriteFileWithoutBackups(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.txt")
	for _, v := range []string{"a\n", "b\n"} {
		if err := atomicWriteFile(path, []byte(v), 0); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(path)
	if string(got) != "b\n" {
		t.Fatalf("content = %q, want b", got)
	}
	if _, err := os.Stat(path + ".bak.1"); !os.IsNotExist(err) {
		t.Fatal("backup should not be created when backups == 0")
	}
}

func TestRollbackHandler(t *testing.T) {
	api := newTestWebuiAPI(t)
	path := filepath.Join(api.workDir, "config.yaml")
	versions := []string{"log:\n  level: v1\n", "log:\n  level: v2\n", "log:\n  level: v3\n"}
	for _, v := range versions {
		if err := atomicWriteFile(path, []byte(v), api.cfg.HistoryBackups); err != nil {
			t.Fatal(err)
		}
	}
	// Backups: .bak.1 = v2, .bak.2 = v1.

	doRollback := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/config/rollback", strings.NewReader(body))
		w := httptest.NewRecorder()
		api.handleRollback(w, req)
		return w
	}

	w := doRollback(`{"path":"config.yaml","revision":2}`)
	if w.Code != http.StatusOK {
		t.Fatalf("rollback status = %d, body = %s", w.Code, w.Body.String())
	}
	var resp map[string]any
	decodeJSONBody(t, w, &resp)
	if resp["status"] != "rolled_back" || resp["revision"] != float64(2) || resp["requires_reload"] != true {
		t.Fatalf("unexpected rollback response: %+v", resp)
	}
	got, err := os.ReadFile(path)
	if err != nil || string(got) != versions[0] {
		t.Fatalf("restored content = %q, err = %v", got, err)
	}
	// Rollback must not rotate backups.
	if b1, _ := os.ReadFile(path + ".bak.1"); string(b1) != versions[1] {
		t.Fatalf("backup .bak.1 changed to %q", b1)
	}
	if b2, _ := os.ReadFile(path + ".bak.2"); string(b2) != versions[0] {
		t.Fatalf("backup .bak.2 changed to %q", b2)
	}

	if w := doRollback(`{"path":"config.yaml","revision":9}`); w.Code != http.StatusBadRequest {
		t.Fatalf("out-of-range revision status = %d", w.Code)
	}
	if w := doRollback(`{"path":"config.yaml","revision":3}`); w.Code != http.StatusNotFound {
		t.Fatalf("missing backup status = %d", w.Code)
	}
	if w := doRollback(`{"path":"../outside.yaml","revision":1}`); w.Code != http.StatusBadRequest {
		t.Fatalf("path traversal status = %d", w.Code)
	}

	api.cfg.AllowWriteConfig = false
	if w := doRollback(`{"path":"config.yaml","revision":1}`); w.Code != http.StatusForbidden {
		t.Fatalf("write disabled status = %d", w.Code)
	}
}

func TestValidateConfigData(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		data    string
		isMain  bool
		wantErr bool
	}{
		{"valid main yaml", "config.yaml", "log:\n  level: info\nwebui:\n  enable: true\n", true, false},
		{"invalid yaml syntax", "config.yaml", "plugins: [unclosed", true, true},
		{"unknown main field", "config.yaml", "unknown_key: 1\n", true, true},
		{"invalid webui policy", "config.yaml", "webui:\n  enable: true\n  listen: \"0.0.0.0:8080\"\n", true, true},
		{"empty main yaml", "config.yaml", "  \n", true, true},
		{"valid rule yaml", "rules/chn.yaml", "domains:\n  - example.com\n", false, false},
		{"invalid rule yaml", "rules/chn.yaml", "a: [", false, true},
		{"valid json", "rules/list.json", `["example.com"]`, false, false},
		{"invalid json", "rules/list.json", `{"a":`, false, true},
		{"valid text rules", "rules/chn.txt", "example.com\n", false, false},
		{"binary text rejected", "rules/chn.txt", "a\x00b", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateConfigData(tt.path, []byte(tt.data), tt.isMain)
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateConfigData() error = %v, wantErr = %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfigHandlers(t *testing.T) {
	api := newTestWebuiAPI(t)
	m := &Mosdns{
		cfg: &Config{
			API:     APIConfig{HTTP: "127.0.0.1:8081"},
			Plugins: []PluginConfig{{Tag: "udp_1", Type: "udp_server"}},
		},
		pluginConfigs: []PluginConfig{
			{Tag: "udp_1", Type: "udp_server", Args: map[string]any{"listen": "127.0.0.1:53"}},
			{Tag: "fwd_1", Type: "forward", Args: map[string]any{"upstreams": []any{}}},
		},
	}
	m.SetMainConfigFile(filepath.Join(api.workDir, "config.yaml"))
	api.m = m

	// Status
	w := httptest.NewRecorder()
	api.handleStatus(w, httptest.NewRequest(http.MethodGet, "/api/v1/status", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	var status webuiStatusResponse
	decodeJSONBody(t, w, &status)
	if status.Version == "" || status.StartTime == "" || status.UptimeSeconds < 0 ||
		status.WorkDir != api.workDir || status.ConfigFile != "config.yaml" ||
		status.Listen.APIHTTP != "127.0.0.1:8081" || status.Listen.WebUI != DefaultWebUIListen ||
		len(status.Listen.DNSServers) != 1 || status.Listen.DNSServers[0].Listen != "127.0.0.1:53" {
		t.Fatalf("unexpected status response: %+v", status)
	}

	// GET config (missing)
	w = httptest.NewRecorder()
	api.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("missing config status = %d", w.Code)
	}

	// PUT config (invalid YAML)
	put := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/v1/config", strings.NewReader(body))
		w := httptest.NewRecorder()
		api.handlePutConfig(w, req)
		return w
	}
	if w := put(`{"path":"config.yaml","content":"plugins: [unclosed"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("invalid yaml status = %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(api.workDir, "config.yaml")); !os.IsNotExist(err) {
		t.Fatal("invalid YAML should not create file")
	}

	// PUT config (traversal)
	if w := put(`{"path":"../escape.yaml","content":"log:\n  level: info\n"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("traversal status = %d", w.Code)
	}

	// PUT config (valid)
	w = put(`{"path":"config.yaml","content":"log:\n  level: info\n"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("valid put status = %d, body = %s", w.Code, w.Body.String())
	}
	var putResp webuiConfigResponse
	decodeJSONBody(t, w, &putResp)
	if !putResp.RequiresReload || !putResp.IsMain || len(putResp.Backups) != 0 {
		t.Fatalf("unexpected put response: %+v", putResp)
	}

	// PUT config second time -> creates backup
	w = put(`{"path":"config.yaml","content":"log:\n  level: debug\n"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("second put status = %d", w.Code)
	}
	decodeJSONBody(t, w, &putResp)
	if len(putResp.Backups) != 1 || putResp.Backups[0].Revision != 1 {
		t.Fatalf("unexpected backups: %+v", putResp.Backups)
	}

	// GET config
	w = httptest.NewRecorder()
	api.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/api/v1/config", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("get config status = %d", w.Code)
	}
	var getResp webuiConfigResponse
	decodeJSONBody(t, w, &getResp)
	if getResp.Content != "log:\n  level: debug\n" || !getResp.IsMain {
		t.Fatalf("unexpected get response: %+v", getResp)
	}

	// GET config with .git path
	w = httptest.NewRecorder()
	api.handleGetConfig(w, httptest.NewRequest(http.MethodGet, "/api/v1/config?path=.git/config", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf(".git path status = %d", w.Code)
	}

	// Write disabled
	api.cfg.AllowWriteConfig = false
	if w := put(`{"path":"config.yaml","content":"log:\n  level: warn\n"}`); w.Code != http.StatusForbidden {
		t.Fatalf("write disabled status = %d", w.Code)
	}

	// Reload must not fake success
	w = httptest.NewRecorder()
	api.handleReload(w, httptest.NewRequest(http.MethodPost, "/api/v1/reload", nil))
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("reload status = %d, want 501", w.Code)
	}
	var reloadResp webuiErrorResponse
	decodeJSONBody(t, w, &reloadResp)
	if reloadResp.Code != "reload_not_supported" || !reloadResp.RestartRequired || reloadResp.Hint == "" {
		t.Fatalf("unexpected reload response: %+v", reloadResp)
	}
}

func TestLogsHandlerAndRedaction(t *testing.T) {
	api := newTestWebuiAPI(t)
	mlog.RecordLogLine("2026-12-30T10:00:00Z\tERROR\tlogin failed password=\"s3cr3t\" token=abc123 Bearer xyz789 Authorization: Basic dXNlcjpwYXNz")
	mlog.RecordLogLine("2026-12-30T10:00:01Z\tINFO\tall plugins loaded")

	w := httptest.NewRecorder()
	api.handleLogs(w, httptest.NewRequest(http.MethodGet, "/api/v1/logs?level=ERROR&tail=5", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("logs status = %d", w.Code)
	}
	var resp webuiLogsResponse
	decodeJSONBody(t, w, &resp)
	if resp.Total < 1 || len(resp.Entries) == 0 {
		t.Fatalf("expected at least one ERROR entry: %+v", resp)
	}
	last := resp.Entries[len(resp.Entries)-1]
	if last.Level != "ERROR" {
		t.Fatalf("level = %q, want ERROR", last.Level)
	}
	for _, secret := range []string{"s3cr3t", "abc123", "xyz789", "dXNlcjpwYXNz"} {
		if strings.Contains(last.Message, secret) {
			t.Fatalf("secret %q leaked in %q", secret, last.Message)
		}
	}
	if !strings.Contains(last.Message, "[REDACTED]") {
		t.Fatalf("expected redaction marker in %q", last.Message)
	}

	{
		w := httptest.NewRecorder()
		api.handleLogs(w, httptest.NewRequest(http.MethodGet, "/api/v1/logs?level=VERBOSE", nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid level status = %d", w.Code)
		}
	}
	{
		w := httptest.NewRecorder()
		api.handleLogs(w, httptest.NewRequest(http.MethodGet, "/api/v1/logs?tail=99999", nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid tail status = %d", w.Code)
		}
	}
	if got := redactSensitive(`{"password":"abc","token":"xyz","note":"ok"}`); strings.Contains(got, "abc") || strings.Contains(got, "xyz") || !strings.Contains(got, `"note":"ok"`) {
		t.Fatalf("JSON redaction failed: %s", got)
	}
}

type fakeDNSQuerier struct{}

func (f *fakeDNSQuerier) Query(_ context.Context, _ *Mosdns, req DNSQueryRequest) (*DNSQueryResult, error) {
	return &DNSQueryResult{
		Domain:     req.Domain,
		QType:      req.Type,
		Rcode:      "NOERROR",
		RcodeValue: 0,
		Answers:    []string{"example.com. 60 IN A 93.184.216.34"},
		ElapsedMS:  1,
	}, nil
}

func TestDNSQueryHandler(t *testing.T) {
	prev := getDNSQuerier()
	RegisterDNSQuerier(&fakeDNSQuerier{})
	defer RegisterDNSQuerier(prev)

	api := newTestWebuiAPI(t)
	query := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/dns-query", strings.NewReader(body))
		w := httptest.NewRecorder()
		api.handleDNSQuery(w, req)
		return w
	}

	valid := query(`{"domain":"example.com","type":"A","timeout_ms":2000}`)
	if valid.Code != http.StatusOK {
		t.Fatalf("valid query status = %d, body = %s", valid.Code, valid.Body.String())
	}
	var res DNSQueryResult
	decodeJSONBody(t, valid, &res)
	if res.Domain != "example.com" || res.QType != "A" || res.Rcode != "NOERROR" || len(res.Answers) != 1 {
		t.Fatalf("unexpected dns result: %+v", res)
	}

	bad := []struct {
		name string
		body string
	}{
		{"empty domain", `{"domain":""}`},
		{"invalid domain", `{"domain":"bad domain..com"}`},
		{"invalid qtype", `{"domain":"example.com","type":"NOPE"}`},
		{"timeout too small", `{"domain":"example.com","timeout_ms":10}`},
		{"timeout too large", `{"domain":"example.com","timeout_ms":60000}`},
		{"plugin and upstream", `{"domain":"example.com","plugin":"p1","upstream":"1.1.1.1"}`},
		{"upstream_tag without plugin", `{"domain":"example.com","upstream_tag":"u1"}`},
		{"invalid json", `{bad`},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			w := query(tt.body)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400, body = %s", w.Code, w.Body.String())
			}
			var errResp webuiErrorResponse
			decodeJSONBody(t, w, &errResp)
			if errResp.Code == "" || errResp.Error == "" {
				t.Fatalf("missing unified error fields: %+v", errResp)
			}
		})
	}
}

func TestWebUIEmbeddedAssets(t *testing.T) {
	cfg := WebUIConfig{Enable: true, Listen: DefaultWebUIListen, HistoryBackups: DefaultWebUIHistoryBackups}
	router := newWebUIRouter(cfg, nil)
	tests := []struct {
		path        string
		contentType string
		needle      string
	}{
		{"/", "text/html; charset=utf-8", "mosdns Web UI"},
		{"/index.html", "text/html; charset=utf-8", "mosdns Web UI"},
		{"/app.js", "application/javascript; charset=utf-8", "/dns-query"},
		{"/style.css", "text/css; charset=utf-8", ":root"},
	}
	for _, tt := range tests {
		req := httptest.NewRequest(http.MethodGet, tt.path, nil)
		req.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status = %d", tt.path, w.Code)
		}
		if got := w.Header().Get("Content-Type"); got != tt.contentType {
			t.Fatalf("%s Content-Type = %q, want %q", tt.path, got, tt.contentType)
		}
		if !strings.Contains(w.Body.String(), tt.needle) {
			t.Fatalf("%s body missing %q", tt.path, tt.needle)
		}
		if got := w.Header().Get("X-Frame-Options"); got != "DENY" {
			t.Fatalf("security headers missing on asset %s", tt.path)
		}
	}
}

func TestValidateOnlyConfig(t *testing.T) {
	api := newTestWebuiAPI(t)
	api.cfg.AllowWriteConfig = false
	req := httptest.NewRequest(http.MethodPut, "/api/v1/config", strings.NewReader(`{"path":"config.yaml","content":"log:\n  level: info\n","validate_only":true}`))
	w := httptest.NewRecorder()
	api.handlePutConfig(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("validate_only status = %d, want 200 (write disabled should not block validation)", w.Code)
	}
	if _, err := os.Stat(filepath.Join(api.workDir, "config.yaml")); !os.IsNotExist(err) {
		t.Fatal("validate_only must not write file")
	}
}

func TestDefaultEntryTag(t *testing.T) {
	m := &Mosdns{pluginConfigs: []PluginConfig{
		{Tag: "fwd", Type: "forward"},
		{Tag: "udp", Type: "udp_server", Args: map[string]any{"entry": "main_seq", "listen": "127.0.0.1:53"}},
	}}
	if got := m.DefaultEntryTag(); got != "main_seq" {
		t.Fatalf("DefaultEntryTag() = %q, want main_seq", got)
	}
}
