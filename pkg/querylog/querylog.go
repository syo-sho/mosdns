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

// Package querylog provides a non-blocking, bounded in-memory recorder for
// real DNS queries. It is intentionally independent of coremain so that the
// DNS server pipeline can record metadata without import cycles.
package querylog

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/IrineSistiana/mosdns/v5/pkg/query_context"
	"github.com/miekg/dns"
	"go.uber.org/zap"
)

const (
	DefaultMaxEntries = 5000
	MaxAllowedEntries = 100000
	DefaultPageSize   = 50
	MaxPageSize       = 200
	maxStoredAnswers  = 20
	subscriberBufSize = 128
	maxSummaryLen     = 240
)

var metaKey = query_context.RegKey()

// DisplayLocation is the fixed UTC+8 time zone used for recorded timestamps.
var DisplayLocation = time.FixedZone("UTC+8", 8*60*60)

// rcodeNameToCode maps standard DNS RCODE names to numeric codes.
// Unknown codes are not mapped and are displayed as-is.
var rcodeNameToCode = map[string]int{
	"NOERROR":  0,
	"FORMERR":  1,
	"SERVFAIL": 2,
	"NXDOMAIN": 3,
	"NOTIMP":   4,
	"REFUSED":  5,
}

// RCodeNameToCode returns the numeric code for a standard RCODE name.
func RCodeNameToCode(name string) (int, bool) {
	code, ok := rcodeNameToCode[strings.ToUpper(strings.TrimSpace(name))]
	return code, ok
}

// RCodeDisplay returns the code and full name for a recorded entry.
// Standard codes are shown as numbers; unknown codes keep their original name.
func RCodeDisplay(e Entry) (string, string) {
	name := strings.ToUpper(strings.TrimSpace(e.Rcode))
	if code, ok := rcodeNameToCode[name]; ok {
		return strconv.Itoa(code), name
	}
	if name == "" {
		return strconv.Itoa(e.RcodeValue), fmt.Sprintf("RCODE%d", e.RcodeValue)
	}
	return name, name
}

// Compact QTYPE display codes used by the Web UI (A -> 4, AAAA -> 6).
var (
	qtypeCompactCodes = map[string]string{"A": "4", "AAAA": "6"}
	qtypeCodeToName   = map[string]string{"4": "A", "6": "AAAA"}
)

// NormalizeQTypeFilter accepts either a compact display code (e.g. "4", "6")
// or a type name (e.g. "A", "AAAA") and returns the canonical type name.
func NormalizeQTypeFilter(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if name, ok := qtypeCodeToName[s]; ok {
		return name
	}
	return s
}

// matchQType accepts the canonical name, a compact code or a case-insensitive name.
func matchQType(e Entry, filter string) bool {
	f := NormalizeQTypeFilter(filter)
	if f == "" {
		return true
	}
	if strings.EqualFold(e.QType, f) {
		return true
	}
	code, ok := qtypeCompactCodes[strings.ToUpper(strings.TrimSpace(e.QType))]
	return ok && code == strings.TrimSpace(filter)
}

// matchRCode accepts either the numeric code or the RCODE name.
func matchRCode(e Entry, filter string) bool {
	f := strings.ToUpper(strings.TrimSpace(filter))
	if f == "" {
		return true
	}
	if f == strings.ToUpper(strings.TrimSpace(e.Rcode)) {
		return true
	}
	if code, err := strconv.Atoi(f); err == nil && code == e.RcodeValue {
		return true
	}
	if code, ok := rcodeNameToCode[f]; ok && code == e.RcodeValue {
		return true
	}
	return false
}

// Config controls query recording.
type Config struct {
	Enable         bool          `yaml:"enable"`
	MaxEntries     int           `yaml:"max_entries"`
	RedactClientIP bool          `yaml:"redact_client_ip"`
	RedactDomain   bool          `yaml:"redact_domain"`
	Persist        PersistConfig `yaml:"persist"`

	// PersistDir is the resolved absolute directory inside the -d working dir.
	// It is set by coremain after validating the configured relative path.
	PersistDir string `yaml:"-"`
}

// Validate applies defaults and checks bounds.
func (c *Config) Validate() error {
	if c.MaxEntries == 0 {
		c.MaxEntries = DefaultMaxEntries
	}
	if c.MaxEntries < 0 || c.MaxEntries > MaxAllowedEntries {
		return fmt.Errorf("webui.query_log.max_entries must be between 0 and %d", MaxAllowedEntries)
	}
	if c.Persist.Enable {
		return c.Persist.Validate()
	}
	return nil
}

// Timing holds a coarse breakdown of query processing in milliseconds.
// entry_ms is the remainder after cache_ms and upstream_ms; the three fields
// approximately sum to elapsed_ms.
type Timing struct {
	CacheMS    float64 `json:"cache_ms"`
	UpstreamMS float64 `json:"upstream_ms"`
	EntryMS    float64 `json:"entry_ms"`
}

// Entry is one recorded DNS request/response.
type Entry struct {
	ID           uint64   `json:"id"`
	Time         string   `json:"time"`
	ClientIP     string   `json:"client_ip"`
	Protocol     string   `json:"protocol"`
	QName        string   `json:"qname"`
	QType        string   `json:"qtype"`
	Rcode        string   `json:"rcode"`
	RcodeValue   int      `json:"rcode_value"`
	ElapsedMS    float64  `json:"elapsed_ms"`
	CacheHit     bool     `json:"cache_hit"`
	Sequence     string   `json:"sequence,omitempty"`
	Upstream     string   `json:"upstream,omitempty"`
	UpstreamAddr string   `json:"upstream_addr,omitempty"`
	Summary      string   `json:"summary"`
	Answers      []string `json:"answers,omitempty"`
	Timing       Timing   `json:"timing"`
	Error        string   `json:"error,omitempty"`
}

// Meta carries in-flight plugin metadata on a query_context.Context.
// It is mutex-protected because lazy cache updates shallow-copy the kv map.
type Meta struct {
	mu           sync.Mutex
	cacheHit     bool
	sequence     string
	upstream     string
	upstreamAddr string
	cacheMS      float64
	upstreamMS   float64
}

// CurrentMeta returns metadata attached to qCtx, without allocating.
func CurrentMeta(qCtx *query_context.Context) *Meta {
	if qCtx == nil || !Global().Enabled() {
		return nil
	}
	if v, ok := qCtx.GetValue(metaKey); ok {
		m, _ := v.(*Meta)
		return m
	}
	return nil
}

func getMeta(qCtx *query_context.Context) *Meta {
	if m := CurrentMeta(qCtx); m != nil {
		return m
	}
	if qCtx == nil {
		return nil
	}
	m := new(Meta)
	qCtx.StoreValue(metaKey, m)
	return m
}

// MarkCacheHit marks this query as served from cache.
func MarkCacheHit(qCtx *query_context.Context) {
	if m := getMeta(qCtx); m != nil {
		m.mu.Lock()
		m.cacheHit = true
		m.mu.Unlock()
	}
}

// AddCacheTime records the cache lookup duration.
func AddCacheTime(qCtx *query_context.Context, ms float64) {
	if m := getMeta(qCtx); m != nil {
		m.mu.Lock()
		m.cacheMS += ms
		m.mu.Unlock()
	}
}

// MarkUpstream records the winning upstream tag, its address and exchange
// duration. tag may be empty; addr is the actual DNS server address.
func MarkUpstream(qCtx *query_context.Context, tag, addr string, ms float64) {
	if m := getMeta(qCtx); m != nil {
		m.mu.Lock()
		if tag != "" {
			m.upstream = tag
		}
		if addr != "" {
			m.upstreamAddr = addr
		}
		m.upstreamMS += ms
		m.mu.Unlock()
	}
}

// MarkSequence records the name/tag of the sequence that handled this query.
func MarkSequence(qCtx *query_context.Context, tag string) {
	if m := getMeta(qCtx); m != nil && tag != "" {
		m.mu.Lock()
		if m.sequence == "" {
			m.sequence = tag
		}
		m.mu.Unlock()
	}
}

// Record is the input for a single query log entry.
type Record struct {
	ClientIP netip.Addr
	Protocol string
	QName    string
	QType    uint16
	Rcode    int
	Elapsed  time.Duration
	Answers  []string
	Error    string
	Meta     *Meta
}

// Filter describes query log search criteria.
type Filter struct {
	QName    string
	Client   string
	QType    string
	Rcode    string
	Keyword  string
	Source   string // "", "memory", "disk", "all"
	Page     int
	PageSize int
}

// Stats is a snapshot of recorder counters.
type Stats struct {
	Enabled      bool    `json:"enabled"`
	Buffered     int     `json:"buffered"`
	MaxEntries   int     `json:"max_entries"`
	Total        uint64  `json:"total"`
	CacheHits    uint64  `json:"cache_hits"`
	CacheHitRate float64 `json:"cache_hit_rate"`
	AvgElapsedMS float64 `json:"avg_elapsed_ms"`
	DiskEnabled  bool    `json:"disk_enabled"`
	DiskFiles    int     `json:"disk_files"`
	DiskBytes    int64   `json:"disk_bytes"`
}

// QueryResult is a paginated response for GET /api/v1/queries.
type QueryResult struct {
	Entries  []Entry `json:"entries"`
	Total    int     `json:"total"`
	Page     int     `json:"page"`
	PageSize int     `json:"page_size"`
	Stats    Stats   `json:"stats"`
}

type runtimeConfig struct {
	cfg     Config
	diskDir string
}

var globalRecorder = NewRecorder()

// Global returns the process-wide recorder used by the DNS pipeline.
func Global() *Recorder { return globalRecorder }

// Recorder is a bounded, non-blocking ring buffer with SSE fan-out.
type Recorder struct {
	rt   atomic.Value // runtimeConfig
	disk atomic.Pointer[diskWriter]

	nextSeq atomic.Uint64

	mu         sync.RWMutex
	buf        []Entry
	head       int
	count      int
	total      uint64
	cacheHits  uint64
	elapsedSum float64
	subs       map[uint64]chan Entry
	nextSub    uint64
}

// NewRecorder creates a disabled recorder with default capacity.
func NewRecorder() *Recorder {
	r := &Recorder{subs: make(map[uint64]chan Entry)}
	r.rt.Store(runtimeConfig{cfg: Config{MaxEntries: DefaultMaxEntries}})
	return r
}

// Configure applies a new config and resets buffered entries and subscribers.
// If disk persistence is enabled but the directory is unusable, the recorder
// logs a warning and degrades to memory-only operation.
func (r *Recorder) Configure(cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	oldWriter := r.disk.Swap(nil)
	if oldWriter != nil {
		oldWriter.Stop()
	}
	r.mu.Lock()
	oldSubs := r.subs
	r.subs = make(map[uint64]chan Entry)
	r.buf = nil
	r.head = 0
	r.count = 0
	r.total = 0
	r.cacheHits = 0
	r.elapsedSum = 0
	r.mu.Unlock()
	for _, ch := range oldSubs {
		close(ch)
	}

	diskDir := ""
	if cfg.Enable && cfg.Persist.Enable {
		if cfg.PersistDir == "" {
			return errors.New("webui.query_log.persist.dir is not resolved")
		}
		diskDir = cfg.PersistDir
		dw, err := newDiskWriter(diskDir, cfg.Persist, func() { r.disk.Store(nil) })
		if err != nil {
			mlog.S().Warn("query log disk persistence disabled, memory only", zap.Error(err))
			diskDir = ""
		} else {
			r.disk.Store(dw)
		}
	}
	r.rt.Store(runtimeConfig{cfg: cfg, diskDir: diskDir})
	return nil
}

// Stop flushes and stops optional disk persistence.
func (r *Recorder) Stop() {
	dw := r.disk.Swap(nil)
	if dw != nil {
		dw.Stop()
	}
}

// Enabled reports whether recording is active. Lock-free for the hot path.
func (r *Recorder) Enabled() bool {
	return r.rt.Load().(runtimeConfig).cfg.Enable
}

// Record appends one entry without blocking the caller.
func (r *Recorder) Record(rec Record) {
	rt := r.rt.Load().(runtimeConfig)
	cfg := rt.cfg
	if !cfg.Enable || cfg.MaxEntries <= 0 {
		return
	}

	qname := NormalizeQName(rec.QName)
	clientIP := FormatClientIP(rec.ClientIP, cfg.RedactClientIP)
	qtype := dns.TypeToString[rec.QType]
	if qtype == "" {
		qtype = fmt.Sprintf("TYPE%d", rec.QType)
	}
	rcode := dns.RcodeToString[rec.Rcode]
	if rcode == "" {
		rcode = fmt.Sprintf("RCODE%d", rec.Rcode)
	}
	elapsedMS := float64(rec.Elapsed) / float64(time.Millisecond)
	if elapsedMS < 0 {
		elapsedMS = 0
	}
	elapsedMS = roundMS(elapsedMS)

	var (
		cacheHit     bool
		sequence     string
		upstream     string
		upstreamAddr string
		cacheMS      float64
		upstreamMS   float64
	)
	if rec.Meta != nil {
		rec.Meta.mu.Lock()
		cacheHit = rec.Meta.cacheHit
		sequence = rec.Meta.sequence
		upstream = rec.Meta.upstream
		upstreamAddr = rec.Meta.upstreamAddr
		cacheMS = rec.Meta.cacheMS
		upstreamMS = rec.Meta.upstreamMS
		rec.Meta.mu.Unlock()
	}
	entryMS := elapsedMS - cacheMS - upstreamMS
	if entryMS < 0 {
		entryMS = 0
	}
	entryMS = roundMS(entryMS)

	answers := make([]string, 0, min(len(rec.Answers), maxStoredAnswers))
	for i, a := range rec.Answers {
		if i >= maxStoredAnswers {
			break
		}
		answers = append(answers, a)
	}
	if cfg.RedactDomain && qname != "" {
		masked := RedactDomain(qname)
		for i, a := range answers {
			answers[i] = replaceFold(a, qname, masked)
		}
	}

	summary := buildSummary(cacheHit, sequence, upstream, upstreamAddr, answers)
	if cfg.RedactDomain && qname != "" {
		summary = replaceFold(summary, qname, RedactDomain(qname))
	}
	if cfg.RedactClientIP && clientIP != "" {
		summary = replaceFold(summary, rec.ClientIP.String(), clientIP)
	}
	if len(summary) > maxSummaryLen {
		summary = summary[:maxSummaryLen] + "..."
	}

	e := Entry{
		ID:           r.nextSeq.Add(1),
		Time:         time.Now().In(DisplayLocation).Format(time.RFC3339Nano),
		ClientIP:     clientIP,
		Protocol:     rec.Protocol,
		QName:        qname,
		QType:        qtype,
		Rcode:        rcode,
		RcodeValue:   rec.Rcode,
		ElapsedMS:    elapsedMS,
		CacheHit:     cacheHit,
		Sequence:     sequence,
		Upstream:     upstream,
		UpstreamAddr: upstreamAddr,
		Summary:      summary,
		Answers:      answers,
		Timing: Timing{
			CacheMS:    roundMS(cacheMS),
			UpstreamMS: roundMS(upstreamMS),
			EntryMS:    entryMS,
		},
		Error: rec.Error,
	}
	if cfg.RedactDomain && e.QName != "" {
		e.QName = RedactDomain(e.QName)
	}

	r.mu.Lock()
	cap := cfg.MaxEntries
	if r.count < cap {
		r.buf = append(r.buf, e)
		r.count++
	} else {
		r.buf[r.head] = e
		r.head = (r.head + 1) % cap
	}
	r.total++
	if e.CacheHit {
		r.cacheHits++
	}
	r.elapsedSum += e.ElapsedMS
	for _, ch := range r.subs {
		select {
		case ch <- e:
		default: // Slow SSE client: drop rather than block the DNS path.
		}
	}
	r.mu.Unlock()
	if dw := r.disk.Load(); dw != nil {
		select {
		case dw.ch <- e: // Drop disk event on full queue; never block DNS.
		default:
		}
	}
}

// Query returns a filtered, newest-first page of entries plus stats.
// Source selects memory (default), disk, or a merged view of both.
func (r *Recorder) Query(f Filter) QueryResult {
	rt := r.rt.Load().(runtimeConfig)
	switch f.Source {
	case "disk":
		return r.queryDisk(f, rt)
	case "all":
		return r.queryAll(f, rt)
	default:
		return r.queryMemory(f, rt)
	}
}

func (r *Recorder) memoryEntries() []Entry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Entry, 0, r.count)
	for k := r.count; k > 0; k-- {
		out = append(out, r.buf[(r.head+k-1)%len(r.buf)])
	}
	return out
}

func (r *Recorder) queryMemory(f Filter, rt runtimeConfig) QueryResult {
	entries := filterEntries(r.memoryEntries(), f)
	r.mu.RLock()
	stats := r.statsLocked(rt)
	r.mu.RUnlock()
	return paginate(entries, f, stats)
}

func (r *Recorder) queryDisk(f Filter, rt runtimeConfig) QueryResult {
	var entries []Entry
	if rt.diskDir != "" {
		diskEntries, _, _ := readDiskEntries(rt.diskDir)
		entries = filterEntries(diskEntries, f)
	}
	r.mu.RLock()
	stats := r.statsLocked(rt)
	r.mu.RUnlock()
	return paginate(entries, f, stats)
}

func (r *Recorder) queryAll(f Filter, rt runtimeConfig) QueryResult {
	mem := r.memoryEntries()
	seen := make(map[string]struct{}, len(mem))
	for _, e := range mem {
		seen[entryKey(e)] = struct{}{}
	}
	merged := mem
	if rt.diskDir != "" {
		diskEntries, _, _ := readDiskEntries(rt.diskDir)
		for _, e := range diskEntries {
			if _, dup := seen[entryKey(e)]; dup {
				continue
			}
			seen[entryKey(e)] = struct{}{}
			merged = append(merged, e)
		}
	}
	// Sort by real timestamp first: IDs restart from 1 after a process restart
	// and collide with IDs persisted before the restart.
	sort.SliceStable(merged, func(i, j int) bool {
		ti, erri := time.Parse(time.RFC3339Nano, merged[i].Time)
		tj, errj := time.Parse(time.RFC3339Nano, merged[j].Time)
		if erri == nil && errj == nil && !ti.Equal(tj) {
			return ti.After(tj)
		}
		if merged[i].Time != merged[j].Time {
			return merged[i].Time > merged[j].Time
		}
		return merged[i].ID > merged[j].ID
	})
	r.mu.RLock()
	stats := r.statsLocked(rt)
	r.mu.RUnlock()
	return paginate(filterEntries(merged, f), f, stats)
}

func entryKey(e Entry) string {
	return fmt.Sprintf("%d|%s|%s", e.ID, e.Time, e.QName)
}

func filterEntries(entries []Entry, f Filter) []Entry {
	qName := strings.ToLower(strings.TrimSpace(f.QName))
	client := strings.ToLower(strings.TrimSpace(f.Client))
	qType := NormalizeQTypeFilter(f.QType)
	rcode := strings.ToUpper(strings.TrimSpace(f.Rcode))
	keyword := strings.ToLower(strings.TrimSpace(f.Keyword))
	matched := make([]Entry, 0, min(len(entries), 64))
	for _, e := range entries {
		if qName != "" && !strings.Contains(strings.ToLower(e.QName), qName) {
			continue
		}
		if client != "" && !strings.Contains(strings.ToLower(e.ClientIP), client) {
			continue
		}
		if !matchQType(e, qType) {
			continue
		}
		if !matchRCode(e, rcode) {
			continue
		}
		if keyword != "" && !matchesKeyword(e, keyword) {
			continue
		}
		matched = append(matched, e)
	}
	return matched
}

func paginate(matched []Entry, f Filter, stats Stats) QueryResult {
	page := f.Page
	if page < 1 {
		page = 1
	}
	pageSize := f.PageSize
	if pageSize <= 0 {
		pageSize = DefaultPageSize
	}
	if pageSize > MaxPageSize {
		pageSize = MaxPageSize
	}
	start := min((page-1)*pageSize, len(matched))
	end := min(start+pageSize, len(matched))
	return QueryResult{
		Entries:  append([]Entry{}, matched[start:end]...),
		Total:    len(matched),
		Page:     page,
		PageSize: pageSize,
		Stats:    stats,
	}
}

// Stats returns recorder counters.
func (r *Recorder) Stats() Stats {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.statsLocked(r.rt.Load().(runtimeConfig))
}

func (r *Recorder) statsLocked(rt runtimeConfig) Stats {
	cfg := rt.cfg
	s := Stats{
		Enabled:     cfg.Enable,
		Buffered:    r.count,
		MaxEntries:  cfg.MaxEntries,
		Total:       r.total,
		CacheHits:   r.cacheHits,
		DiskEnabled: r.disk.Load() != nil,
	}
	if r.total > 0 {
		s.CacheHitRate = float64(r.cacheHits) / float64(r.total)
		s.AvgElapsedMS = roundMS(r.elapsedSum / float64(r.total))
	}
	if rt.diskDir != "" {
		s.DiskFiles, s.DiskBytes = diskStats(rt.diskDir)
	}
	return s
}

// Clear empties the ring buffer, resets counters and clears persisted files.
func (r *Recorder) Clear() {
	r.mu.Lock()
	r.buf = nil
	r.head = 0
	r.count = 0
	r.total = 0
	r.cacheHits = 0
	r.elapsedSum = 0
	r.mu.Unlock()
	if dw := r.disk.Load(); dw != nil {
		dw.clear()
	}
}

// Subscribe registers a live SSE subscriber. The channel is buffered and
// non-blocking; slow consumers miss events instead of stalling DNS queries.
func (r *Recorder) Subscribe() (uint64, <-chan Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.nextSub++
	id := r.nextSub
	ch := make(chan Entry, subscriberBufSize)
	r.subs[id] = ch
	return id, ch
}

// Unsubscribe removes a subscriber and closes its channel.
func (r *Recorder) Unsubscribe(id uint64) {
	r.mu.Lock()
	ch, ok := r.subs[id]
	if ok {
		delete(r.subs, id)
	}
	r.mu.Unlock()
	if ok {
		close(ch)
	}
}

// NormalizeQName lowercases a name, strips trailing dots and malformed :port
// suffixes (e.g. "Example.COM.:53" -> "example.com"), and removes control chars.
func NormalizeQName(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	s = strings.Trim(strings.ToLower(b.String()), ".")
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		port := s[i+1:]
		if isDigits(port) && !strings.Contains(s[:i], ":") {
			s = s[:i]
		}
	}
	return strings.Trim(s, ".")
}

// RedactDomain masks a qname while preserving its last label (e.g. "***.com").
func RedactDomain(qname string) string {
	if qname == "" {
		return ""
	}
	if i := strings.LastIndexByte(qname, '.'); i > 0 {
		return "***" + qname[i:]
	}
	return "***"
}

// FormatClientIP formats an IP address, optionally masking host bits
// (IPv4 /24, IPv6 /48).
func FormatClientIP(addr netip.Addr, redact bool) string {
	if !addr.IsValid() {
		return ""
	}
	addr = addr.Unmap()
	if !redact {
		return addr.String()
	}
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked().Addr().String()
}

func buildSummary(cacheHit bool, sequence, upstream, upstreamAddr string, answers []string) string {
	parts := make([]string, 0, 6)
	if cacheHit {
		parts = append(parts, "cache hit")
	}
	if sequence != "" {
		parts = append(parts, "seq:"+sequence)
	}
	if upstream != "" {
		parts = append(parts, "upstream:"+upstream)
	}
	if upstreamAddr != "" && upstreamAddr != upstream {
		parts = append(parts, "dns:"+upstreamAddr)
	}
	highlighted := make([]string, 0, 3)
	for _, rr := range answers {
		fields := strings.Fields(rr)
		if len(fields) < 5 {
			continue
		}
		typ := fields[3]
		if typ != "A" && typ != "AAAA" && typ != "CNAME" {
			continue
		}
		candidate := typ + ":" + strings.TrimSuffix(fields[4], ".")
		seen := false
		for _, h := range highlighted {
			if h == candidate {
				seen = true
				break
			}
		}
		if !seen {
			highlighted = append(highlighted, candidate)
		}
		if len(highlighted) >= 3 {
			break
		}
	}
	if len(highlighted) > 0 {
		parts = append(parts, highlighted...)
	} else {
		// No A/AAAA/CNAME highlight: still show the actual response records.
		raw := 0
		for _, rr := range answers {
			compact := compactAnswer(rr)
			if compact == "" {
				continue
			}
			parts = append(parts, compact)
			raw++
			if raw >= 2 {
				break
			}
		}
	}
	return strings.Join(parts, " · ")
}

func compactAnswer(rr string) string {
	s := strings.Join(strings.Fields(rr), " ")
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return s
}

func matchesKeyword(e Entry, kw string) bool {
	if matchRCode(e, kw) ||
		(kw != "" && matchQType(e, kw)) ||
		strings.Contains(strings.ToLower(e.QName), kw) ||
		strings.Contains(strings.ToLower(e.ClientIP), kw) ||
		strings.Contains(strings.ToLower(e.Summary), kw) ||
		strings.Contains(strings.ToLower(e.Upstream), kw) ||
		strings.Contains(strings.ToLower(e.UpstreamAddr), kw) ||
		strings.Contains(strings.ToLower(e.Sequence), kw) ||
		strings.Contains(strings.ToLower(e.Error), kw) {
		return true
	}
	for _, a := range e.Answers {
		if strings.Contains(strings.ToLower(a), kw) {
			return true
		}
	}
	return false
}

func replaceFold(s, old, new string) string {
	if old == "" || s == "" {
		return s
	}
	var b strings.Builder
	lower := strings.ToLower(s)
	target := strings.ToLower(old)
	for {
		i := strings.Index(lower, target)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(new)
		s = s[i+len(target):]
		lower = lower[i+len(target):]
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func roundMS(v float64) float64 {
	return float64(int64(v*1000+0.5)) / 1000
}

// Global recorder shortcuts for use in the DNS pipeline.
func Enabled() bool          { return globalRecorder.Enabled() }
func RecordQuery(rec Record) { globalRecorder.Record(rec) }
