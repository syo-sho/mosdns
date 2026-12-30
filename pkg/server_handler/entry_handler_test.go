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
 * but WITHOUT ANY WARRANTY; without even the implied purpose or FITNESS
 * FOR A PARTICULAR PURPOSE.  See the GNU General Public License for
 * more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with mosdns.  If not, see <https://www.gnu.org/licenses/>.
 */

package server_handler

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/IrineSistiana/mosdns/v5/pkg/pool"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/IrineSistiana/mosdns/v5/pkg/querylog"
	"github.com/IrineSistiana/mosdns/v5/pkg/server"
	"github.com/miekg/dns"
)

type stubExec struct{ resp *dns.Msg }

func (s stubExec) Exec(_ context.Context, qCtx *query_context.Context) error {
	if s.resp != nil {
		qCtx.SetResponse(s.resp.Copy())
	}
	return nil
}

func TestEntryHandlerQueryHook(t *testing.T) {
	if err := querylog.Global().Configure(querylog.Config{Enable: true, MaxEntries: 10}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = querylog.Global().Configure(querylog.Config{}) })

	q := new(dns.Msg)
	q.SetQuestion("Example.COM.:53.", dns.TypeA)
	answer := new(dns.Msg)
	answer.SetReply(q)
	answer.Answer = append(answer.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.:53.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   netip.MustParseAddr("93.184.216.34").AsSlice(),
	})

	h := NewEntryHandler(EntryHandlerOpts{
		Entry:         stubExec{resp: answer},
		QueryRecorder: querylog.RecordQuery,
	})
	payload := h.Handle(context.Background(), q, server.QueryMeta{
		ClientAddr: netip.MustParseAddr("192.168.1.20"),
		FromUDP:    true,
		Protocol:   "udp",
	}, pool.PackBuffer)
	if payload == nil {
		t.Fatal("no DNS response")
	}
	pool.ReleaseBuf(payload)

	entries := querylog.Global().Query(querylog.Filter{}).Entries
	if len(entries) != 1 {
		t.Fatalf("expected 1 recorded entry, got %d", len(entries))
	}
	e := entries[0]
	if e.QName != "example.com" || e.QType != "A" || e.Rcode != "NOERROR" ||
		e.Protocol != "udp" || e.ClientIP != "192.168.1.20" {
		t.Fatalf("unexpected entry: %+v", e)
	}
	if len(e.Answers) != 1 || !strings.Contains(e.Summary, "A:93.184.216.34") {
		t.Fatalf("answers/summary = %v / %q", e.Answers, e.Summary)
	}
}

func TestEntryHandlerSERVFAILRefusedAndMeta(t *testing.T) {
	if err := querylog.Global().Configure(querylog.Config{Enable: true, MaxEntries: 10}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = querylog.Global().Configure(querylog.Config{}) })

	q := new(dns.Msg)
	q.SetQuestion("err.example.com.", dns.TypeHTTPS)
	h := NewEntryHandler(EntryHandlerOpts{
		Entry:         stubExec{}, // no response -> REFUSED
		QueryRecorder: querylog.RecordQuery,
	})
	payload := h.Handle(context.Background(), q, server.QueryMeta{Protocol: "doh"}, pool.PackBuffer)
	if payload == nil {
		t.Fatal("no DNS response")
	}
	pool.ReleaseBuf(payload)
	e := querylog.Global().Query(querylog.Filter{}).Entries[0]
	if e.Rcode != "REFUSED" || e.Protocol != "doh" || e.QType != "HTTPS" {
		t.Fatalf("unexpected entry: %+v", e)
	}
}
