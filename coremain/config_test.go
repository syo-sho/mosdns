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
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/querylog"
)

func loadConfigFromYAML(t *testing.T, content string) (*Config, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := loadConfig(path)
	return cfg, err
}

func TestLoadConfigWebUIDisabledByDefault(t *testing.T) {
	cfg, err := loadConfigFromYAML(t, `
log:
  level: info
api:
  http: "127.0.0.1:8081"
`)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.API.HTTP != "127.0.0.1:8081" {
		t.Fatalf("unexpected api.http: %q", cfg.API.HTTP)
	}
	if cfg.WebUI.Enable {
		t.Fatal("webui should be disabled by default")
	}
	if err := cfg.WebUI.Validate(); err != nil {
		t.Fatalf("Validate() on disabled config failed: %v", err)
	}
	if cfg.WebUI.Listen != "" || cfg.WebUI.HasAuth() {
		t.Fatalf("disabled config was mutated: %+v", cfg.WebUI)
	}
}

func TestLoadConfigWebUIFull(t *testing.T) {
	cfg, err := loadConfigFromYAML(t, `
include:
  - "extra.yaml"
api:
  http: "127.0.0.1:8081"
webui:
  enable: true
  listen: "127.0.0.1:9090"
  basic_auth_user: "admin"
  basic_auth_password: "secret"
  token: "test-token-value"
  allow_write_config: true
  history_backups: 12
`)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Include) != 1 || cfg.Include[0] != "extra.yaml" {
		t.Fatalf("unexpected include: %v", cfg.Include)
	}
	want := WebUIConfig{
		Enable:            true,
		Listen:            "127.0.0.1:9090",
		BasicAuthUser:     "admin",
		BasicAuthPassword: "secret",
		Token:             "test-token-value",
		AllowWriteConfig:  true,
		HistoryBackups:    12,
	}
	if cfg.WebUI != want {
		t.Fatalf("WebUI = %+v, want %+v", cfg.WebUI, want)
	}
	if err := cfg.WebUI.Validate(); err != nil {
		t.Fatalf("Validate() failed: %v", err)
	}
	if !cfg.WebUI.HasAuth() {
		t.Fatal("HasAuth() = false, want true")
	}
}

func TestLoadConfigWebUIUnknownField(t *testing.T) {
	_, err := loadConfigFromYAML(t, `
webui:
  enable: true
  unknown_field: 1
`)
	if err == nil {
		t.Fatal("expected error for unknown webui field")
	}
	if !strings.Contains(err.Error(), "unknown_field") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestWebUIConfigValidate(t *testing.T) {
	tests := []struct {
		name    string
		cfg     WebUIConfig
		wantErr string
		want    WebUIConfig
	}{
		{
			name: "disabled ignores invalid fields",
			cfg:  WebUIConfig{Listen: "0.0.0.0:8080", HistoryBackups: -1},
			want: WebUIConfig{Listen: "0.0.0.0:8080", HistoryBackups: -1},
		},
		{
			name: "defaults on loopback",
			cfg:  WebUIConfig{Enable: true},
			want: WebUIConfig{
				Enable:         true,
				Listen:         DefaultWebUIListen,
				HistoryBackups: DefaultWebUIHistoryBackups,
			},
		},
		{
			name: "ipv6 loopback without auth",
			cfg:  WebUIConfig{Enable: true, Listen: "[::1]:8080"},
			want: WebUIConfig{
				Enable:         true,
				Listen:         "[::1]:8080",
				HistoryBackups: DefaultWebUIHistoryBackups,
			},
		},
		{
			name: "localhost without auth",
			cfg:  WebUIConfig{Enable: true, Listen: "LOCALHOST:8080"},
			want: WebUIConfig{
				Enable:         true,
				Listen:         "LOCALHOST:8080",
				HistoryBackups: DefaultWebUIHistoryBackups,
			},
		},
		{
			name: "non-loopback with token",
			cfg:  WebUIConfig{Enable: true, Listen: "0.0.0.0:8080", Token: "s3cr3t-token"},
			want: WebUIConfig{
				Enable:         true,
				Listen:         "0.0.0.0:8080",
				Token:          "s3cr3t-token",
				HistoryBackups: DefaultWebUIHistoryBackups,
			},
		},
		{
			name: "non-loopback with basic auth",
			cfg: WebUIConfig{
				Enable:            true,
				Listen:            "192.168.1.10:8080",
				BasicAuthUser:     "admin",
				BasicAuthPassword: "pass",
			},
			want: WebUIConfig{
				Enable:            true,
				Listen:            "192.168.1.10:8080",
				BasicAuthUser:     "admin",
				BasicAuthPassword: "pass",
				HistoryBackups:    DefaultWebUIHistoryBackups,
			},
		},
		{
			name:    "wildcard listen without auth",
			cfg:     WebUIConfig{Enable: true, Listen: ":8080"},
			wantErr: "requires basic auth or token",
		},
		{
			name:    "lan listen without auth",
			cfg:     WebUIConfig{Enable: true, Listen: "0.0.0.0:8080"},
			wantErr: "requires basic auth or token",
		},
		{
			name:    "missing port",
			cfg:     WebUIConfig{Enable: true, Listen: "127.0.0.1"},
			wantErr: "missing or invalid port",
		},
		{
			name:    "half basic auth",
			cfg:     WebUIConfig{Enable: true, BasicAuthUser: "admin"},
			wantErr: "must be set together",
		},
		{
			name:    "negative history backups",
			cfg:     WebUIConfig{Enable: true, HistoryBackups: -1},
			wantErr: "history_backups",
		},
		{
			name:    "too many history backups",
			cfg:     WebUIConfig{Enable: true, HistoryBackups: MaxWebUIHistoryBackups + 1},
			wantErr: "history_backups",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			err := cfg.Validate()
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Validate() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Validate() unexpected error: %v", err)
			}
			if cfg != tt.want {
				t.Fatalf("Validate() mutated config to %+v, want %+v", cfg, tt.want)
			}
		})
	}
}

func TestLoadConfigQueryLog(t *testing.T) {
	cfg, err := loadConfigFromYAML(t, `
webui:
  enable: true
  listen: "127.0.0.1:8080"
  query_log:
    enable: true
    max_entries: 300
    redact_client_ip: true
    redact_domain: true
`)
	if err != nil {
		t.Fatal(err)
	}
	want := querylog.Config{Enable: true, MaxEntries: 300, RedactClientIP: true, RedactDomain: true}
	if cfg.WebUI.QueryLog != want {
		t.Fatalf("QueryLog = %+v, want %+v", cfg.WebUI.QueryLog, want)
	}
	if err := cfg.WebUI.Validate(); err != nil {
		t.Fatalf("Validate() failed: %v", err)
	}

	bad, err := loadConfigFromYAML(t, `
webui:
  enable: true
  query_log:
    enable: true
    max_entries: 999999
`)
	if err != nil {
		t.Fatal(err)
	}
	if err := bad.WebUI.Validate(); err == nil || !strings.Contains(err.Error(), "max_entries") {
		t.Fatalf("expected max_entries error, got %v", err)
	}

	_, err = loadConfigFromYAML(t, `
webui:
  enable: true
  query_log:
    unknown_field: 1
`)
	if err == nil || !strings.Contains(err.Error(), "unknown_field") {
		t.Fatalf("expected unknown_field error, got %v", err)
	}
}
