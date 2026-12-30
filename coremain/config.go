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
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/IrineSistiana/mosdns/v5/pkg/querylog"
)

const (
	// DefaultWebUIListen binds the Web UI to loopback only.
	DefaultWebUIListen = "127.0.0.1:8080"
	// DefaultWebUIHistoryBackups is used when webui.history_backups is omitted or 0.
	DefaultWebUIHistoryBackups = 5
	// MaxWebUIHistoryBackups caps the number of retained config backups.
	MaxWebUIHistoryBackups = 100
)

type Config struct {
	Log     mlog.LogConfig `yaml:"log"`
	Include []string       `yaml:"include"`
	Plugins []PluginConfig `yaml:"plugins"`
	API     APIConfig      `yaml:"api"`
	WebUI   WebUIConfig    `yaml:"webui"`
}

// PluginConfig represents a plugin config
type PluginConfig struct {
	// Tag for this plugin. Optional. If omitted, this plugin will
	// be registered with a random tag.
	Tag string `yaml:"tag"`

	// Type, required.
	Type string `yaml:"type"`

	// Args, might be required by some plugins.
	// The type of Args is depended on RegNewPluginFunc.
	// If it's a map[string]any, it will be converted by mapstruct.
	Args any `yaml:"args"`
}

type APIConfig struct {
	HTTP string `yaml:"http"`
}

// WebUIConfig configures the optional Web UI. It is disabled by default.
//
// Access policy: when no authentication is configured, the Web UI listens on
// loopback only and rejects non-loopback clients. A non-loopback listen address
// requires Basic Auth and/or a Bearer token to be configured explicitly.
type WebUIConfig struct {
	Enable            bool            `yaml:"enable"`
	Listen            string          `yaml:"listen"`
	BasicAuthUser     string          `yaml:"basic_auth_user"`
	BasicAuthPassword string          `yaml:"basic_auth_password"`
	Token             string          `yaml:"token"`
	AllowWriteConfig  bool            `yaml:"allow_write_config"`
	HistoryBackups    int             `yaml:"history_backups"`
	QueryLog          querylog.Config `yaml:"query_log"`
}

// HasAuth reports whether explicit authentication credentials are configured.
func (c WebUIConfig) HasAuth() bool {
	return c.hasBasicAuth() || len(c.Token) > 0
}

func (c WebUIConfig) hasBasicAuth() bool {
	return len(c.BasicAuthUser) > 0 && len(c.BasicAuthPassword) > 0
}

// Validate applies defaults and checks the access policy. It is a no-op when
// the Web UI is disabled.
func (c *WebUIConfig) Validate() error {
	if !c.Enable {
		return nil
	}
	if len(c.Listen) == 0 {
		c.Listen = DefaultWebUIListen
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("webui.listen %q: missing or invalid port: %w", c.Listen, err)
	}
	if (len(c.BasicAuthUser) == 0) != (len(c.BasicAuthPassword) == 0) {
		return errors.New("webui: basic_auth_user and basic_auth_password must be set together")
	}
	if c.HistoryBackups < 0 || c.HistoryBackups > MaxWebUIHistoryBackups {
		return fmt.Errorf("webui.history_backups must be between 0 and %d", MaxWebUIHistoryBackups)
	}
	if c.HistoryBackups == 0 {
		c.HistoryBackups = DefaultWebUIHistoryBackups
	}
	if !webuiIsLoopbackListen(c.Listen) && !c.HasAuth() {
		return errors.New("webui: non-loopback listen address requires basic auth or token")
	}
	if c.QueryLog.Enable {
		return c.QueryLog.Validate()
	}
	return nil
}

// webuiIsLoopbackListen reports whether the host part of a listen address is
// loopback. An empty host (e.g. ":8080") means all interfaces and is not loopback.
func webuiIsLoopbackListen(listen string) bool {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	return webuiIsLoopbackHost(host)
}

func webuiIsLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}
