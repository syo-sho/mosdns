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
	"sync"
	"time"
)

// DNSQueryRequest is a Web UI DNS test request.
type DNSQueryRequest struct {
	Domain      string
	Type        string
	Timeout     time.Duration
	Plugin      string
	Upstream    string
	UpstreamTag string
}

// DNSQueryResult is a JSON-friendly DNS test response.
type DNSQueryResult struct {
	Domain     string   `json:"domain"`
	QType      string   `json:"qtype"`
	Plugin     string   `json:"plugin,omitempty"`
	Upstream   string   `json:"upstream,omitempty"`
	Rcode      string   `json:"rcode"`
	RcodeValue int      `json:"rcode_value"`
	Answers    []string `json:"answers"`
	ElapsedMS  int64    `json:"elapsed_ms"`
}

// DNSQuerier executes DNS queries against the running mosdns instance.
// Implemented by package plugin to avoid import cycles with coremain.
type DNSQuerier interface {
	Query(ctx context.Context, m *Mosdns, req DNSQueryRequest) (*DNSQueryResult, error)
}

var dnsQuerierRegistry struct {
	sync.RWMutex
	q DNSQuerier
}

// RegisterDNSQuerier installs the DNS query executor.
func RegisterDNSQuerier(q DNSQuerier) {
	dnsQuerierRegistry.Lock()
	dnsQuerierRegistry.q = q
	dnsQuerierRegistry.Unlock()
}

func getDNSQuerier() DNSQuerier {
	dnsQuerierRegistry.RLock()
	defer dnsQuerierRegistry.RUnlock()
	return dnsQuerierRegistry.q
}

// DefaultEntryTag returns the entry plugin tag used by the first configured
// DNS server (udp/tcp/http/quic), or an empty string if none is configured.
func (m *Mosdns) DefaultEntryTag() string {
	if m == nil {
		return ""
	}
	for _, pc := range m.pluginConfigs {
		switch pc.Type {
		case "udp_server", "tcp_server", "http_server", "quic_server":
			if args, ok := pc.Args.(map[string]any); ok {
				if entry, _ := args["entry"].(string); entry != "" {
					return entry
				}
			}
		}
	}
	return ""
}
