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
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func webUIRequest(cfg WebUIConfig, method, target, remoteAddr string, headers map[string]string, secure bool) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.RemoteAddr = remoteAddr
	if secure {
		req.TLS = &tls.ConnectionState{}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	newWebUIRouter(cfg, nil).ServeHTTP(w, req)
	return w
}

func basicHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestWebUIAuthMiddleware(t *testing.T) {
	noAuth := WebUIConfig{Enable: true, Listen: DefaultWebUIListen, HistoryBackups: DefaultWebUIHistoryBackups}
	basicOnly := WebUIConfig{
		Enable:            true,
		Listen:            "0.0.0.0:8080",
		BasicAuthUser:     "admin",
		BasicAuthPassword: "s3cr3t-pass",
		HistoryBackups:    DefaultWebUIHistoryBackups,
	}
	tokenOnly := WebUIConfig{
		Enable:         true,
		Listen:         "0.0.0.0:8080",
		Token:          "long-random-token-value",
		HistoryBackups: DefaultWebUIHistoryBackups,
	}
	both := WebUIConfig{
		Enable:            true,
		Listen:            "0.0.0.0:8080",
		BasicAuthUser:     "admin",
		BasicAuthPassword: "s3cr3t-pass",
		Token:             "long-random-token-value",
		HistoryBackups:    DefaultWebUIHistoryBackups,
	}

	tests := []struct {
		name       string
		cfg        WebUIConfig
		remoteAddr string
		headers    map[string]string
		wantStatus int
		wantCode   string
	}{
		{"no auth from loopback", noAuth, "127.0.0.1:54321", nil, http.StatusOK, ""},
		{"no auth from ipv6 loopback", noAuth, "[::1]:54321", nil, http.StatusOK, ""},
		{"no auth from unix socket", noAuth, "@", nil, http.StatusOK, ""},
		{"no auth from lan", noAuth, "192.168.1.20:54321", nil, http.StatusForbidden, "remote_access_denied"},
		{"no auth from public", noAuth, "203.0.113.10:54321", nil, http.StatusForbidden, "remote_access_denied"},
		{"spoofed xff does not grant access", noAuth, "203.0.113.10:54321", map[string]string{"X-Forwarded-For": "127.0.0.1"}, http.StatusForbidden, "remote_access_denied"},
		{"invalid remote addr", noAuth, "not-an-addr", nil, http.StatusForbidden, "remote_access_denied"},

		{"basic correct from lan", basicOnly, "192.168.1.20:54321", map[string]string{"Authorization": basicHeader("admin", "s3cr3t-pass")}, http.StatusOK, ""},
		{"basic correct from loopback", basicOnly, "127.0.0.1:54321", map[string]string{"Authorization": basicHeader("admin", "s3cr3t-pass")}, http.StatusOK, ""},
		{"basic wrong password", basicOnly, "192.168.1.20:54321", map[string]string{"Authorization": basicHeader("admin", "wrong")}, http.StatusUnauthorized, "unauthorized"},
		{"basic wrong user", basicOnly, "192.168.1.20:54321", map[string]string{"Authorization": basicHeader("guest", "s3cr3t-pass")}, http.StatusUnauthorized, "unauthorized"},
		{"basic missing header", basicOnly, "192.168.1.20:54321", nil, http.StatusUnauthorized, "unauthorized"},
		{"token as basic password rejected", basicOnly, "127.0.0.1:54321", map[string]string{"Authorization": basicHeader("admin", "long-random-token-value")}, http.StatusUnauthorized, "unauthorized"},

		{"bearer token correct", tokenOnly, "203.0.113.10:54321", map[string]string{"Authorization": "Bearer long-random-token-value"}, http.StatusOK, ""},
		{"bearer token lowercase scheme", tokenOnly, "203.0.113.10:54321", map[string]string{"Authorization": "bearer long-random-token-value"}, http.StatusOK, ""},
		{"bearer token wrong", tokenOnly, "203.0.113.10:54321", map[string]string{"Authorization": "Bearer wrong-token"}, http.StatusUnauthorized, "unauthorized"},
		{"bearer token empty", tokenOnly, "203.0.113.10:54321", map[string]string{"Authorization": "Bearer "}, http.StatusUnauthorized, "unauthorized"},
		{"token from loopback still requires auth", tokenOnly, "127.0.0.1:54321", nil, http.StatusUnauthorized, "unauthorized"},

		{"both configured: basic works", both, "203.0.113.10:54321", map[string]string{"Authorization": basicHeader("admin", "s3cr3t-pass")}, http.StatusOK, ""},
		{"both configured: bearer works", both, "203.0.113.10:54321", map[string]string{"Authorization": "Bearer long-random-token-value"}, http.StatusOK, ""},
		{"both configured: bad credentials", both, "203.0.113.10:54321", map[string]string{"Authorization": "Bearer nope"}, http.StatusUnauthorized, "unauthorized"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := webUIRequest(tt.cfg, http.MethodGet, "/api/status", tt.remoteAddr, tt.headers, false)
			if w.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tt.wantStatus, w.Body.String())
			}
			var resp webuiErrorResponse
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response is not valid JSON: %v (body: %s)", err, w.Body.String())
			}
			if resp.Code != tt.wantCode {
				t.Fatalf("error code = %q, want %q", resp.Code, tt.wantCode)
			}
			if tt.wantStatus == http.StatusUnauthorized {
				if got := w.Header().Get("WWW-Authenticate"); got == "" {
					t.Fatal("missing WWW-Authenticate header on 401")
				}
			}
			if got := w.Header().Get("Content-Type"); got != "application/json; charset=utf-8" {
				t.Fatalf("Content-Type = %q", got)
			}
		})
	}
}

func TestWebUIAuthChallenge(t *testing.T) {
	tests := []struct {
		cfg  WebUIConfig
		want string
	}{
		{WebUIConfig{}, ""},
		{WebUIConfig{BasicAuthUser: "u", BasicAuthPassword: "p"}, `Basic realm="mosdns webui"`},
		{WebUIConfig{Token: "t"}, `Bearer realm="mosdns webui"`},
		{WebUIConfig{BasicAuthUser: "u", BasicAuthPassword: "p", Token: "t"}, `Basic realm="mosdns webui", Bearer realm="mosdns webui"`},
	}
	for _, tt := range tests {
		if got := webuiAuthChallenge(tt.cfg); got != tt.want {
			t.Errorf("webuiAuthChallenge() = %q, want %q", got, tt.want)
		}
	}
}

func TestWebUISecurityHeaders(t *testing.T) {
	cfg := WebUIConfig{Enable: true, Listen: DefaultWebUIListen, HistoryBackups: DefaultWebUIHistoryBackups}
	w := webUIRequest(cfg, http.MethodGet, "/api/status", "127.0.0.1:1234", nil, false)
	h := w.Header()
	want := map[string]string{
		"Content-Security-Policy":      "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'",
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "no-referrer",
		"Cache-Control":                "no-store",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Permissions-Policy":           "geolocation=(), microphone=(), camera=()",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("header %s = %q, want %q", k, got, v)
		}
	}
	if got := h.Get("Strict-Transport-Security"); got != "" {
		t.Errorf("HSTS should not be set for plaintext requests, got %q", got)
	}
	if got := h.Get("Server"); got != "" {
		t.Errorf("Server header should be removed, got %q", got)
	}

	wTLS := webUIRequest(cfg, http.MethodGet, "/api/status", "127.0.0.1:1234", nil, true)
	if got := wTLS.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=63072000") {
		t.Errorf("HSTS missing on TLS request, got %q", got)
	}
}

func TestWebUIJSONErrorHandlers(t *testing.T) {
	cfg := WebUIConfig{Enable: true, Listen: DefaultWebUIListen, HistoryBackups: DefaultWebUIHistoryBackups}
	tests := []struct {
		method     string
		target     string
		wantStatus int
		wantCode   string
	}{
		{http.MethodGet, "/no-such-path", http.StatusNotFound, "not_found"},
		{http.MethodPost, "/api/status", http.StatusMethodNotAllowed, "method_not_allowed"},
	}
	for _, tt := range tests {
		w := webUIRequest(cfg, tt.method, tt.target, "127.0.0.1:1234", nil, false)
		if w.Code != tt.wantStatus {
			t.Fatalf("%s %s: status = %d, want %d", tt.method, tt.target, w.Code, tt.wantStatus)
		}
		var resp webuiErrorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%s %s: invalid JSON: %v", tt.method, tt.target, err)
		}
		if resp.Code != tt.wantCode || resp.Error == "" {
			t.Fatalf("%s %s: unexpected error body: %+v", tt.method, tt.target, resp)
		}
	}
}
