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

package coremain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/IrineSistiana/mosdns/v5/pkg/querylog"
	"github.com/IrineSistiana/mosdns/v5/pkg/safe_close"
	"github.com/miekg/dns"
)

func enableTestQueryLog(t *testing.T) {
	t.Helper()
	if err := querylog.Global().Configure(querylog.Config{Enable: true, MaxEntries: 100}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = querylog.Global().Configure(querylog.Config{}) })
}

func TestQueryAPI(t *testing.T) {
	enableTestQueryLog(t)
	api := newTestWebuiAPI(t)

	querylog.Global().Record(querylog.Record{
		ClientIP: netip.MustParseAddr("192.168.1.10"),
		Protocol: "udp",
		QName:    "Example.COM.:53",
		QType:    dns.TypeA,
		Rcode:    dns.RcodeSuccess,
		Elapsed:  4 * time.Millisecond,
		Answers:  []string{"example.com.\t10\tIN\tA\t93.184.216.34"},
	})
	querylog.Global().Record(querylog.Record{
		ClientIP: netip.MustParseAddr("10.0.0.2"),
		Protocol: "doh",
		QName:    "missing.example.org",
		QType:    dns.TypeAAAA,
		Rcode:    dns.RcodeNameError,
		Elapsed:  8 * time.Millisecond,
	})

	w := httptest.NewRecorder()
	api.handleGetQueries(w, httptest.NewRequest(http.MethodGet, "/api/v1/queries?page=1&page_size=10", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET queries status = %d", w.Code)
	}
	var res querylog.QueryResult
	decodeJSONBody(t, w, &res)
	if res.Total != 2 || len(res.Entries) != 2 || res.Stats.Total != 2 {
		t.Fatalf("query result = %+v", res)
	}
	if res.Entries[0].QName != "missing.example.org" || res.Entries[1].QName != "example.com" {
		t.Fatalf("unexpected order: %+v", res.Entries)
	}

	for _, tc := range []struct {
		url  string
		want int
	}{
		{"/api/v1/queries?qname=example.com", 1},
		{"/api/v1/queries?client=192.168.1", 1},
		{"/api/v1/queries?type=AAAA", 1},
		{"/api/v1/queries?rcode=NOERROR", 1},
		{"/api/v1/queries?q=93.184.216.34", 1},
		{"/api/v1/queries?page=2&page_size=1", 2},
	} {
		w := httptest.NewRecorder()
		api.handleGetQueries(w, httptest.NewRequest(http.MethodGet, tc.url, nil))
		var r querylog.QueryResult
		decodeJSONBody(t, w, &r)
		if r.Total != tc.want {
			t.Errorf("%s: total = %d, want %d", tc.url, r.Total, tc.want)
		}
	}

	w = httptest.NewRecorder()
	api.handleClearQueries(w, httptest.NewRequest(http.MethodDelete, "/api/v1/queries", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("DELETE status = %d", w.Code)
	}
	if got := querylog.Global().Query(querylog.Filter{}); got.Total != 0 || got.Stats.Total != 0 {
		t.Fatalf("not cleared: %+v", got)
	}

	w = httptest.NewRecorder()
	querylog.Global().Record(querylog.Record{QName: "a.test", QType: dns.TypeA, Rcode: dns.RcodeSuccess})
	api.handleClearQueries(w, httptest.NewRequest(http.MethodPost, "/api/v1/queries/clear", nil))
	if w.Code != http.StatusOK || querylog.Global().Query(querylog.Filter{}).Total != 0 {
		t.Fatalf("POST clear failed: status=%d", w.Code)
	}
}

// syncRecorder serializes access to httptest.ResponseRecorder across the
// SSE handler goroutine and the test goroutine.
type syncRecorder struct {
	mu  sync.Mutex
	rec *httptest.ResponseRecorder
}

func (s *syncRecorder) Header() http.Header { return s.rec.Header() }
func (s *syncRecorder) Write(b []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Write(b)
}
func (s *syncRecorder) WriteHeader(code int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec.WriteHeader(code)
}
func (s *syncRecorder) Flush() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.rec.Flush()
}
func (s *syncRecorder) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Body.String()
}
func (s *syncRecorder) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rec.Body.Len()
}

func TestQueryAPIFilterCompat(t *testing.T) {
	enableTestQueryLog(t)
	api := newTestWebuiAPI(t)
	querylog.Global().Record(querylog.Record{
		ClientIP: netip.MustParseAddr("10.1.1.1"), Protocol: "udp",
		QName: "a.example.com", QType: dns.TypeA, Rcode: dns.RcodeSuccess,
	})
	querylog.Global().Record(querylog.Record{
		ClientIP: netip.MustParseAddr("10.1.1.2"), Protocol: "udp",
		QName: "b.example.com", QType: dns.TypeAAAA, Rcode: dns.RcodeNameError,
	})
	for _, tc := range []struct {
		url  string
		want int
	}{
		{"/api/v1/queries?type=4", 1},
		{"/api/v1/queries?type=A", 1},
		{"/api/v1/queries?type=6&rcode=3", 1},
		{"/api/v1/queries?type=AAAA&rcode=NXDOMAIN", 1},
		{"/api/v1/queries?rcode=0", 1},
		{"/api/v1/queries?q=3", 1},
		{"/api/v1/queries?q=NXDOMAIN", 1},
		{"/api/v1/queries?q=6", 1},
	} {
		w := httptest.NewRecorder()
		api.handleGetQueries(w, httptest.NewRequest(http.MethodGet, tc.url, nil))
		var r querylog.QueryResult
		decodeJSONBody(t, w, &r)
		if r.Total != tc.want {
			t.Errorf("%s: total = %d, want %d", tc.url, r.Total, tc.want)
		}
	}
}

func TestPersistDirPathValidation(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Skipf("symlink creation unsupported: %v", err)
	}
	for _, rel := range []string{
		"../outside",
		"logs/../../outside",
		"/etc/query_logs",
		`C:\Windows\query_logs`,
		"escape",
		"escape/subdir",
		".git/logs",
	} {
		if _, err := safeConfigPath(root, rel); err == nil {
			t.Errorf("safeConfigPath(%q) unexpectedly succeeded", rel)
		}
	}
	if _, err := safeConfigPath(root, "query_logs"); err != nil {
		t.Fatalf("safeConfigPath(query_logs) failed: %v", err)
	}

	// initWebUI must reject escaping persist dirs before starting a listener.
	m := &Mosdns{logger: mlog.Nop(), sc: safe_close.NewSafeClose(), cfg: &Config{}}
	cfg := WebUIConfig{
		Enable: true,
		Listen: "127.0.0.1:0",
		QueryLog: querylog.Config{
			Enable: true,
			Persist: querylog.PersistConfig{
				Enable:          true,
				Dir:             "../outside",
				MaxSizeMB:       1,
				MaxFileMB:       1,
				FlushIntervalMS: 50,
				BatchSize:       1,
			},
		},
	}
	if err := m.initWebUI(cfg); err == nil || !strings.Contains(err.Error(), "persist.dir") {
		t.Fatalf("initWebUI expected persist.dir error, got %v", err)
	}
}

func TestQueryAPISource(t *testing.T) {
	dir := t.TempDir()
	cfg := querylog.Config{
		Enable:     true,
		MaxEntries: 100,
		Persist: querylog.PersistConfig{
			Enable:          true,
			Dir:             dir,
			MaxSizeMB:       1,
			MaxFileMB:       1,
			FlushIntervalMS: 50,
			BatchSize:       1,
		},
		PersistDir: dir,
	}
	if err := querylog.Global().Configure(cfg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = querylog.Global().Configure(querylog.Config{}) })

	querylog.Global().Record(querylog.Record{
		ClientIP: netip.MustParseAddr("10.0.0.1"), Protocol: "udp",
		QName: "source.example.com", QType: dns.TypeA, Rcode: dns.RcodeSuccess,
	})
	for i := 0; i < 40; i++ {
		if s := querylog.Global().Stats(); s.DiskFiles > 0 && s.DiskBytes > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	api := newTestWebuiAPI(t)
	for _, source := range []string{"", "memory", "disk", "all"} {
		w := httptest.NewRecorder()
		api.handleGetQueries(w, httptest.NewRequest(http.MethodGet, "/api/v1/queries?source="+source, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("source=%q status = %d", source, w.Code)
		}
		var r querylog.QueryResult
		decodeJSONBody(t, w, &r)
		if r.Total != 1 || len(r.Entries) != 1 || r.Entries[0].QName != "source.example.com" {
			t.Fatalf("source=%q result = %+v", source, r)
		}
	}
	w := httptest.NewRecorder()
	api.handleGetQueries(w, httptest.NewRequest(http.MethodGet, "/api/v1/queries?source=invalid", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid source status = %d, want 400", w.Code)
	}
}

func TestQueryStreamAPI(t *testing.T) {
	enableTestQueryLog(t)
	api := newTestWebuiAPI(t)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/queries/stream", nil)
	ctx, cancel := context.WithCancel(req.Context())
	req = req.WithContext(ctx)
	w := &syncRecorder{rec: httptest.NewRecorder()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		api.handleQueriesStream(w, req)
	}()
	// Wait for subscription to become active.
	for i := 0; i < 50; i++ {
		if w.Len() > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q", ct)
	}
	querylog.Global().Record(querylog.Record{
		ClientIP: netip.MustParseAddr("127.0.0.1"),
		Protocol: "udp",
		QName:    "stream.example.com",
		QType:    dns.TypeA,
		Rcode:    dns.RcodeSuccess,
	})
	for i := 0; i < 50; i++ {
		if strings.Contains(w.String(), "stream.example.com") {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	body := w.String()
	if !strings.Contains(body, "event: stats") || !strings.Contains(body, "event: query") {
		t.Fatalf("missing SSE events: %s", body)
	}
	var found bool
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "data: ") {
			var e querylog.Entry
			if json.Unmarshal([]byte(strings.TrimPrefix(line, "data: ")), &e) == nil && e.QName == "stream.example.com" {
				found = true
			}
		}
	}
	if !found {
		t.Fatalf("SSE query event was not valid JSON: %s", body)
	}
}
