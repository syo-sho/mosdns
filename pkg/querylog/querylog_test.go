package querylog

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
)

func testRecord(qname string, qtype uint16, rcode int, client string) Record {
	return Record{
		ClientIP: netip.MustParseAddr(client),
		Protocol: "udp",
		QName:    qname,
		QType:    qtype,
		Rcode:    rcode,
		Elapsed:  12 * time.Millisecond,
		Answers:  []string{qname + "\t10\tIN\tA\t93.184.216.34"},
	}
}

func TestNormalizeQName(t *testing.T) {
	cases := [][2]string{
		{"Example.COM.", "example.com"},
		{"example.com:53", "example.com"},
		{"EXAMPLE.COM.:15353", "example.com"},
		{"  www.Example.Com..  ", "www.example.com"},
		{"bad\x00name.com", "badname.com"},
		{"example.com:abc", "example.com:abc"},
	}
	for _, c := range cases {
		if got := NormalizeQName(c[0]); got != c[1] {
			t.Errorf("NormalizeQName(%q) = %q, want %q", c[0], got, c[1])
		}
	}
}

func TestConfigValidate(t *testing.T) {
	var c Config
	if err := c.Validate(); err != nil || c.MaxEntries != DefaultMaxEntries {
		t.Fatalf("default config = %+v, err = %v", c, err)
	}
	c.MaxEntries = -1
	if err := c.Validate(); err == nil {
		t.Fatal("negative max_entries should fail")
	}
	c.MaxEntries = MaxAllowedEntries + 1
	if err := c.Validate(); err == nil {
		t.Fatal("oversized max_entries should fail")
	}
}

func TestRingEvictionAndStats(t *testing.T) {
	r := NewRecorder()
	if err := r.Configure(Config{Enable: true, MaxEntries: 3}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		r.Record(testRecord(fmt.Sprintf("q%d.example.com", i), dns.TypeA, dns.RcodeSuccess, "192.168.1.10"))
	}
	got := r.Query(Filter{})
	if got.Total != 3 || got.Stats.Total != 5 || got.Stats.Buffered != 3 {
		t.Fatalf("unexpected result: total=%d stats=%+v", got.Total, got.Stats)
	}
	want := []string{"q4.example.com", "q3.example.com", "q2.example.com"}
	for i, w := range want {
		if got.Entries[i].QName != w {
			t.Fatalf("entry[%d] = %q, want %q", i, got.Entries[i].QName, w)
		}
	}
	if got.Entries[0].ID != 5 {
		t.Fatalf("ID = %d, want 5", got.Entries[0].ID)
	}
	r.Clear()
	if s := r.Stats(); s.Total != 0 || s.Buffered != 0 {
		t.Fatalf("stats after clear = %+v", s)
	}
}

func TestFilterAndPagination(t *testing.T) {
	r := NewRecorder()
	if err := r.Configure(Config{Enable: true, MaxEntries: 100}); err != nil {
		t.Fatal(err)
	}
	recs := []Record{
		testRecord("a.example.com", dns.TypeA, dns.RcodeSuccess, "192.168.1.1"),
		testRecord("b.example.com", dns.TypeAAAA, dns.RcodeNameError, "192.168.1.2"),
		testRecord("c.other.org", dns.TypeHTTPS, dns.RcodeServerFailure, "10.0.0.5"),
	}
	for _, rec := range recs {
		r.Record(rec)
	}
	cases := []struct {
		name string
		f    Filter
		want int
	}{
		{"qname", Filter{QName: "example.com"}, 2},
		{"client", Filter{Client: "192.168.1"}, 2},
		{"qtype", Filter{QType: "https"}, 1},
		{"rcode", Filter{Rcode: "NXDOMAIN"}, 1},
		{"keyword", Filter{Keyword: "c.other.org"}, 1},
		{"combined", Filter{QName: "example", QType: "AAAA"}, 1},
	}
	for _, c := range cases {
		got := r.Query(c.f)
		if got.Total != c.want {
			t.Errorf("%s: total = %d, want %d", c.name, got.Total, c.want)
		}
	}
	p := r.Query(Filter{Page: 2, PageSize: 2})
	if p.Total != 3 || len(p.Entries) != 1 || p.Entries[0].QName != "a.example.com" {
		t.Fatalf("page 2 = %+v", p)
	}
}

func TestRedaction(t *testing.T) {
	r := NewRecorder()
	if err := r.Configure(Config{Enable: true, MaxEntries: 10, RedactClientIP: true, RedactDomain: true}); err != nil {
		t.Fatal(err)
	}
	r.Record(testRecord("www.example.com", dns.TypeA, dns.RcodeSuccess, "192.168.1.123"))
	e := r.Query(Filter{}).Entries[0]
	if e.ClientIP != "192.168.1.0" {
		t.Fatalf("client IP = %q, want 192.168.1.0", e.ClientIP)
	}
	if e.QName != "***.com" {
		t.Fatalf("qname = %q, want ***.com", e.QName)
	}
	if strings.Contains(e.Summary, "example.com") {
		t.Fatalf("summary leaked domain: %q", e.Summary)
	}
	if ipv6 := FormatClientIP(netip.MustParseAddr("2001:db8:1:2::abcd"), true); ipv6 != "2001:db8:1::" {
		t.Fatalf("ipv6 masked = %q", ipv6)
	}
}

func TestMetaHooksAndTimingBreakdown(t *testing.T) {
	if err := Global().Configure(Config{Enable: true, MaxEntries: 10}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = Global().Configure(Config{}) }()

	qCtx := query_context.NewContext(new(dns.Msg))
	MarkCacheHit(qCtx)
	MarkSequence(qCtx, "main_sequence")
	MarkUpstream(qCtx, "ali_doh", "https://dns.alidns.com/dns-query", 8)
	AddCacheTime(qCtx, 1.5)
	Copy := qCtx.Copy()
	MarkCacheHit(Copy)

	rec := testRecord("Example.COM.:53", dns.TypeA, dns.RcodeSuccess, "127.0.0.1")
	rec.Meta = getMeta(qCtx)
	Global().Record(rec)
	e := Global().Query(Filter{}).Entries[0]
	if !e.CacheHit || e.Sequence != "main_sequence" || e.Upstream != "ali_doh" ||
		e.UpstreamAddr != "https://dns.alidns.com/dns-query" {
		t.Fatalf("meta not recorded: %+v", e)
	}
	if !strings.HasSuffix(e.Time, "+08:00") {
		t.Fatalf("timestamp is not UTC+8: %q", e.Time)
	}
	if !strings.Contains(e.Summary, "dns:https://dns.alidns.com/dns-query") {
		t.Fatalf("upstream address missing from summary: %q", e.Summary)
	}
	if Global().Query(Filter{Keyword: "dns.alidns.com"}).Total != 1 {
		t.Fatal("keyword search did not match upstream address")
	}
	if e.QName != "example.com" || e.QType != "A" || e.Rcode != "NOERROR" {
		t.Fatalf("fields = %+v", e)
	}
	if e.Timing.CacheMS != 1.5 || e.Timing.UpstreamMS != 8 || e.Timing.EntryMS != 2.5 {
		t.Fatalf("timing = %+v", e.Timing)
	}
	if !strings.Contains(e.Summary, "cache hit") || !strings.Contains(e.Summary, "A:93.184.216.34") {
		t.Fatalf("summary = %q", e.Summary)
	}
	if Global().Stats().CacheHits != 1 {
		t.Fatal("cache hit counter not incremented")
	}
}

func TestSubscribeNonBlocking(t *testing.T) {
	r := NewRecorder()
	if err := r.Configure(Config{Enable: true, MaxEntries: 10}); err != nil {
		t.Fatal(err)
	}
	id, ch := r.Subscribe()
	defer r.Unsubscribe(id)
	for i := 0; i < subscriberBufSize+50; i++ {
		r.Record(testRecord("a.example.com", dns.TypeA, dns.RcodeSuccess, "127.0.0.1"))
	}
	if len(ch) != subscriberBufSize {
		t.Fatalf("subscriber buffer len = %d, want %d", len(ch), subscriberBufSize)
	}
	if First := <-ch; First.QName != "a.example.com" {
		t.Fatalf("first event = %+v", First)
	}
	r.Unsubscribe(id)
	for range ch { // drain buffered events
	}
	if _, ok := <-ch; ok {
		t.Fatal("channel should be closed on unsubscribe")
	}
}

func TestRCODEMappingAndDisplay(t *testing.T) {
	cases := []struct {
		name string
		code int
		cell string
	}{
		{"NOERROR", 0, "0"},
		{"FORMERR", 1, "1"},
		{"SERVFAIL", 2, "2"},
		{"NXDOMAIN", 3, "3"},
		{"NOTIMP", 4, "4"},
		{"REFUSED", 5, "5"},
	}
	for _, c := range cases {
		got, ok := RCodeNameToCode(c.name)
		if !ok || got != c.code {
			t.Errorf("RCodeNameToCode(%q) = %d, %v; want %d", c.name, got, ok, c.code)
		}
		cell, title := RCodeDisplay(Entry{Rcode: c.name, RcodeValue: c.code})
		if cell != c.cell || title != c.name {
			t.Errorf("RCodeDisplay(%q) = %q, %q; want %q, %q", c.name, cell, title, c.cell, c.name)
		}
	}
	if _, ok := RCodeNameToCode("YXDOMAIN"); ok {
		t.Error("unknown RCODE should not be mapped")
	}
	cell, title := RCodeDisplay(Entry{Rcode: "YXDOMAIN", RcodeValue: 6})
	if cell != "YXDOMAIN" || title != "YXDOMAIN" {
		t.Fatalf("unknown RCODE display = %q, %q", cell, title)
	}
}

func TestQTypeAndRCodeFilterCompat(t *testing.T) {
	r := NewRecorder()
	if err := r.Configure(Config{Enable: true, MaxEntries: 100}); err != nil {
		t.Fatal(err)
	}
	recs := []Record{
		testRecord("a.example.com", dns.TypeA, dns.RcodeSuccess, "10.1.1.1"),
		testRecord("b.example.com", dns.TypeAAAA, dns.RcodeNameError, "10.1.1.2"),
		testRecord("c.example.com", dns.TypeHTTPS, dns.RcodeServerFailure, "10.0.0.5"),
		testRecord("d.example.com", dns.TypeTXT, dns.RcodeRefused, "10.0.0.7"),
	}
	for _, rec := range recs {
		rec.Answers = []string{rec.QName + "\t10\tIN\tA\t1.1.1.1"}
		r.Record(rec)
	}
	cases := []struct {
		name   string
		filter Filter
		want   int
	}{
		{"type code A", Filter{QType: "4"}, 1},
		{"type code AAAA", Filter{QType: "6"}, 1},
		{"type name A", Filter{QType: "A"}, 1},
		{"type lowercase", Filter{QType: "aaaa"}, 1},
		{"type https name", Filter{QType: "HTTPS"}, 1},
		{"type txt name", Filter{QType: "TXT"}, 1},
		{"rcode code 0", Filter{Rcode: "0"}, 1},
		{"rcode name NOERROR", Filter{Rcode: "NOERROR"}, 1},
		{"rcode code 3", Filter{Rcode: "3"}, 1},
		{"rcode name NXDOMAIN", Filter{Rcode: "NXDOMAIN"}, 1},
		{"rcode lowercase refused", Filter{Rcode: "refused"}, 1},
		{"rcode code 5", Filter{Rcode: "5"}, 1},
		{"rcode code 2", Filter{Rcode: "2"}, 1},
		{"keyword rcode code", Filter{Keyword: "3"}, 1},
		{"keyword rcode name", Filter{Keyword: "NXDOMAIN"}, 1},
		{"keyword type code", Filter{Keyword: "6"}, 1},
		{"combined code filter", Filter{QType: "6", Rcode: "3"}, 1},
	}
	for _, c := range cases {
		if got := r.Query(c.filter).Total; got != c.want {
			t.Errorf("%s: total = %d, want %d", c.name, got, c.want)
		}
	}
}

func TestSummaryFallsBackToAnswerRecords(t *testing.T) {
	if got := buildSummary(false, "", "", "", []string{
		"example.com.\t300\tIN\tMX\t10 mail.example.com.",
		"example.com.\t300\tIN\tTXT\t\"v=spf1 -all\"",
	}); !strings.Contains(got, "MX") || !strings.Contains(got, "TXT") {
		t.Fatalf("summary did not include answer records: %q", got)
	}
	if got := buildSummary(false, "", "", "https://1.1.1.1/dns-query", nil); got != "dns:https://1.1.1.1/dns-query" {
		t.Fatalf("summary = %q", got)
	}
	// Long answers are compacted to avoid an oversized summary line.
	long := "example.com.\t300\tIN\tTXT\t\"" + strings.Repeat("x", 200) + "\""
	if got := buildSummary(false, "", "", "", []string{long}); len(got) > maxSummaryLen || !strings.Contains(got, "...") {
		t.Fatalf("long answer summary = %q (len=%d)", got, len(got))
	}
}

func TestDisabledRecorderNoOp(t *testing.T) {
	r := NewRecorder()
	r.Record(testRecord("a.example.com", dns.TypeA, dns.RcodeSuccess, "127.0.0.1"))
	if got := r.Query(Filter{}); got.Total != 0 || got.Stats.Enabled {
		t.Fatalf("disabled recorder = %+v", got)
	}
}
