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

package plugin

import (
	"context"
	"fmt"
	"time"

	"github.com/IrineSistiana/mosdns/v5/coremain"
	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/server"
	"github.com/IrineSistiana/mosdns/v5/pkg/server_handler"
	"github.com/IrineSistiana/mosdns/v5/pkg/upstream"
	"github.com/IrineSistiana/mosdns/v5/plugin/executable/sequence"
	"github.com/miekg/dns"
)

func init() {
	coremain.RegisterDNSQuerier(&webuiDNSQuerier{})
}

type webuiDNSQuerier struct{}

type upstreamTagExchanger interface {
	ExchangeWithUpstream(ctx context.Context, q *dns.Msg, tag string) (*dns.Msg, error)
}

func (q *webuiDNSQuerier) Query(ctx context.Context, m *coremain.Mosdns, req coremain.DNSQueryRequest) (*coremain.DNSQueryResult, error) {
	if m == nil {
		return nil, fmt.Errorf("mosdns instance is not available")
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, req.Timeout)
	defer cancel()

	question := new(dns.Msg)
	question.SetQuestion(dns.Fqdn(req.Domain), dns.StringToType[req.Type])
	question.RecursionDesired = true

	var resp *dns.Msg
	var err error
	switch {
	case req.Upstream != "":
		u, uErr := upstream.NewUpstream(req.Upstream, upstream.Opt{Logger: m.Logger()})
		if uErr != nil {
			return nil, fmt.Errorf("invalid upstream %q: %w", req.Upstream, uErr)
		}
		defer u.Close()
		var wire []byte
		wire, err = question.Pack()
		if err != nil {
			return nil, err
		}
		var raw *[]byte
		raw, err = u.ExchangeContext(ctx, wire)
		if err != nil {
			return nil, err
		}
		resp = new(dns.Msg)
		if err = resp.Unpack(*raw); err != nil {
			return nil, err
		}
		resp.Id = question.Id
	default:
		entry := req.Plugin
		if entry == "" {
			entry = m.DefaultEntryTag()
		}
		if entry == "" {
			return nil, fmt.Errorf("no default DNS entry configured; specify plugin or upstream")
		}
		p := m.GetPlugin(entry)
		if p == nil {
			return nil, fmt.Errorf("plugin %q not found", entry)
		}
		if req.UpstreamTag != "" {
			ex, ok := p.(upstreamTagExchanger)
			if !ok {
				return nil, fmt.Errorf("plugin %q does not support upstream_tag", entry)
			}
			resp, err = ex.ExchangeWithUpstream(ctx, question, req.UpstreamTag)
			if err != nil {
				return nil, err
			}
		} else {
			exec := sequence.ToExecutable(p)
			if exec == nil {
				return nil, fmt.Errorf("plugin %q is not executable", entry)
			}
			h := server_handler.NewEntryHandler(server_handler.EntryHandlerOpts{
				Logger:       m.Logger(),
				Entry:        exec,
				QueryTimeout: req.Timeout,
			})
			payload := h.Handle(ctx, question, server.QueryMeta{}, pool.PackBuffer)
			if payload == nil {
				return nil, fmt.Errorf("plugin %q returned no DNS response", entry)
			}
			defer pool.ReleaseBuf(payload)
			resp = new(dns.Msg)
			if err := resp.Unpack(*payload); err != nil {
				return nil, err
			}
		}
	}

	answers := make([]string, 0, len(resp.Answer))
	const maxAnswers = 100
	for i, rr := range resp.Answer {
		if i >= maxAnswers {
			answers = append(answers, fmt.Sprintf("... (%d answers truncated)", len(resp.Answer)-maxAnswers))
			break
		}
		answers = append(answers, rr.String())
	}
	rcode, ok := dns.RcodeToString[resp.Rcode]
	if !ok {
		rcode = fmt.Sprintf("RCODE%d", resp.Rcode)
	}
	return &coremain.DNSQueryResult{
		Domain:     dns.Fqdn(req.Domain),
		QType:      req.Type,
		Plugin:     req.Plugin,
		Upstream:   req.Upstream,
		Rcode:      rcode,
		RcodeValue: resp.Rcode,
		Answers:    answers,
		ElapsedMS:  time.Since(start).Milliseconds(),
	}, nil
}
