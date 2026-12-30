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
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// webuiErrorResponse is the unified JSON error body for the Web UI.
type webuiErrorResponse struct {
	Error           string `json:"error"`
	Code            string `json:"code"`
	Hint            string `json:"hint,omitempty"`
	RestartRequired bool   `json:"restart_required,omitempty"`
}

func writeWebUIJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeWebUIJSONError(w http.ResponseWriter, status int, code, message string) {
	writeWebUIJSON(w, status, webuiErrorResponse{Error: message, Code: code})
}

// webuiSecurityHeaders applies hardening headers to every Web UI response.
func webuiSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Del("Server")
		h.Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
		if r.TLS != nil {
			h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// webuiAuthMiddleware enforces the Web UI access policy.
//
// When credentials are configured, both local and remote clients must
// authenticate with either HTTP Basic Auth or a Bearer token. Otherwise, only
// loopback clients are allowed. X-Forwarded-For and similar headers are never
// trusted for granting access.
func webuiAuthMiddleware(cfg WebUIConfig) func(http.Handler) http.Handler {
	authEnabled := cfg.HasAuth()
	challenge := webuiAuthChallenge(cfg)
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !authEnabled {
				if !webuiIsLocalClient(r) {
					writeWebUIJSONError(w, http.StatusForbidden, "remote_access_denied", "remote access requires authentication")
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			if webuiCheckAuth(r, cfg) {
				next.ServeHTTP(w, r)
				return
			}
			w.Header().Set("WWW-Authenticate", challenge)
			writeWebUIJSONError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
		})
	}
}

func webuiAuthChallenge(cfg WebUIConfig) string {
	var schemes []string
	if cfg.hasBasicAuth() {
		schemes = append(schemes, `Basic realm="mosdns webui"`)
	}
	if len(cfg.Token) > 0 {
		schemes = append(schemes, `Bearer realm="mosdns webui"`)
	}
	return strings.Join(schemes, ", ")
}

func webuiCheckAuth(r *http.Request, cfg WebUIConfig) bool {
	if cfg.hasBasicAuth() {
		user, pass, ok := r.BasicAuth()
		if ok {
			userOK := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.BasicAuthUser)) == 1
			passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(cfg.BasicAuthPassword)) == 1
			if userOK && passOK {
				return true
			}
		}
	}
	if len(cfg.Token) > 0 {
		const prefix = "Bearer "
		header := r.Header.Get("Authorization")
		if len(header) > len(prefix) && strings.EqualFold(header[:len(prefix)], prefix) {
			token := strings.TrimSpace(header[len(prefix):])
			if subtle.ConstantTimeCompare([]byte(token), []byte(cfg.Token)) == 1 {
				return true
			}
		}
	}
	return false
}

// webuiIsLocalClient derives the client address solely from RemoteAddr.
// Unix domain socket requests ("@") are considered local.
func webuiIsLocalClient(r *http.Request) bool {
	if strings.HasPrefix(r.RemoteAddr, "@") {
		return true
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}
