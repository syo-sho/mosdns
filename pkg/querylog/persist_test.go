package querylog

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func makeDiskEntry(id uint64, qname string, pad int) Entry {
	answers := []string{}
	if pad > 0 {
		answers = append(answers, fmt.Sprintf("%s\t10\tIN\tTXT\t%s", qname, strings.Repeat("x", pad)))
	}
	return Entry{
		ID:         id,
		Time:       time.Now().Format(time.RFC3339Nano),
		ClientIP:   "10.0.0.1",
		Protocol:   "udp",
		QName:      qname,
		QType:      "A",
		Rcode:      "NOERROR",
		RcodeValue: 0,
		ElapsedMS:  1.2,
		Summary:    "A:1.2.3.4",
		Answers:    answers,
	}
}

func TestPersistRotationAndCleanup(t *testing.T) {
	dir := t.TempDir()
	const maxFile = 600
	const maxSize = 1500
	dw := &diskWriter{
		dir:          dir,
		maxFileBytes: maxFile,
		maxSizeBytes: maxSize,
		batchSize:    2,
		flushEvery:   time.Hour,
		ch:           make(chan Entry, 16),
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
	}
	if err := dw.openActive(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		dw.mu.Lock()
		if dw.file != nil {
			_ = dw.file.Close()
			dw.file = nil
		}
		dw.mu.Unlock()
	})
	// Write 40 entries with ~200 byte payloads -> multiple rotations and cleanup.
	batch := make([]Entry, 0, 40)
	for i := 1; i <= 40; i++ {
		batch = append(batch, makeDiskEntry(uint64(i), fmt.Sprintf("q%d.example.com", i), 150))
	}
	if err := dw.writeBatch(batch); err != nil {
		t.Fatal(err)
	}
	_, total := listDiskFiles(dir)
	if total > maxSize {
		t.Fatalf("total disk size %d exceeds max_size %d", total, maxSize)
	}
	// Hysteresis: total must be <= 90% of max_size after cleanup.
	if total > maxSize*9/10 {
		t.Fatalf("total disk size %d did not reach hysteresis target %d", total, maxSize*9/10)
	}
	files, _ := listDiskFiles(dir)
	if len(files) < 2 {
		t.Fatalf("expected rotation to create multiple files, got %d", len(files))
	}
	var rotated int
	for _, f := range files {
		if f.name == activeLogFileName {
			if f.size > maxFile {
				t.Fatalf("active file size %d > max_file %d", f.size, maxFile)
			}
			continue
		}
		rotated++
		if f.size > maxFile+16 {
			t.Fatalf("rotated file %s size %d > max_file %d", f.name, f.size, maxFile)
		}
	}
	if rotated == 0 {
		t.Fatal("no rotated files found")
	}
	_ = dw.file.Close()
	dw.stopCh = nil // run() was not started; avoid double close
}

func TestPersistConfigAndJSONL(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		Enable:     true,
		MaxEntries: 100,
		Persist: PersistConfig{
			Enable:          true,
			Dir:             dir,
			MaxSizeMB:       1,
			MaxFileMB:       1,
			FlushIntervalMS: 50,
			BatchSize:       2,
		},
		PersistDir: dir,
	}
	r := NewRecorder()
	if err := r.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	defer r.Stop()
	for i := 1; i <= 5; i++ {
		r.Record(Record{
			ClientIP: netip.MustParseAddr("10.0.0.1"),
			Protocol: "udp",
			QName:    fmt.Sprintf("persist%d.example.com", i),
			QType:    dns.TypeA,
			Rcode:    dns.RcodeSuccess,
			Elapsed:  time.Millisecond,
		})
	}
	// Wait for batch/flush to land on disk.
	var diskEntries []Entry
	for i := 0; i < 40; i++ {
		diskEntries, _, _ = readDiskEntries(dir)
		if len(diskEntries) >= 5 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(diskEntries) != 5 {
		t.Fatalf("disk entries = %d, want 5", len(diskEntries))
	}
	if diskEntries[0].QName != "persist5.example.com" {
		t.Fatalf("newest disk entry = %q", diskEntries[0].QName)
	}
	if got := r.Query(Filter{Source: "memory"}).Total; got != 5 {
		t.Fatalf("source=memory total = %d", got)
	}
	if got := r.Query(Filter{Source: "disk"}).Total; got != 5 {
		t.Fatalf("source=disk total = %d", got)
	}
	if got := r.Query(Filter{Source: "all"}).Total; got != 5 {
		t.Fatalf("source=all total (dedup) = %d", got)
	}
	if got := r.Query(Filter{Source: "disk", QName: "persist3"}).Total; got != 1 {
		t.Fatalf("source=disk filtered total = %d", got)
	}
	stats := r.Stats()
	if !stats.DiskEnabled || stats.DiskFiles == 0 || stats.DiskBytes == 0 {
		t.Fatalf("stats = %+v", stats)
	}
}

func TestPersistFullQueueNonBlocking(t *testing.T) {
	dir := t.TempDir()
	r := NewRecorder()
	cfg := Config{
		Enable:     true,
		MaxEntries: 10000,
		Persist: PersistConfig{
			Enable:          true,
			Dir:             dir,
			MaxSizeMB:       1,
			MaxFileMB:       1,
			FlushIntervalMS: 1000,
			BatchSize:       1,
		},
		PersistDir: dir,
	}
	if err := r.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	// Replace the active writer with a stalled channel (capacity 2, no consumer)
	// to simulate a full disk queue. Stop the real writer first so its file handle
	// is released before TempDir cleanup.
	realWriter := r.disk.Swap(nil)
	if realWriter != nil {
		realWriter.Stop()
	}
	stalled := &diskWriter{
		ch:     make(chan Entry, 2),
		stopCh: make(chan struct{}),
		doneCh: make(chan struct{}),
	}
	close(stalled.doneCh)
	r.disk.Store(stalled)

	start := time.Now()
	for i := 0; i < 5000; i++ {
		r.Record(Record{
			ClientIP: netip.MustParseAddr("10.0.0.1"),
			Protocol: "udp",
			QName:    "full-queue.example.com",
			QType:    dns.TypeA,
			Rcode:    dns.RcodeSuccess,
		})
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("Record blocked for %v on full disk queue", elapsed)
	}
	if got := r.Query(Filter{}).Total; got != 5000 {
		t.Fatalf("memory ring entries = %d, want 5000", got)
	}
	if len(stalled.ch) != 2 {
		t.Fatalf("disk queue len = %d, want 2", len(stalled.ch))
	}
	_ = r.Configure(Config{})
}

func TestPersistDegradesWhenDirUnwritable(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewRecorder()
	cfg := Config{
		Enable:     true,
		MaxEntries: 10,
		Persist: PersistConfig{
			Enable:          true,
			Dir:             blocker,
			MaxSizeMB:       1,
			MaxFileMB:       1,
			FlushIntervalMS: 50,
			BatchSize:       1,
		},
		PersistDir: blocker,
	}
	if err := r.Configure(cfg); err != nil {
		t.Fatalf("Configure should degrade rather than fail: %v", err)
	}
	if r.disk.Load() != nil {
		t.Fatal("disk writer should be nil when dir is unwritable")
	}
	r.Record(Record{QName: "memory-only.example.com", QType: dns.TypeA, Rcode: dns.RcodeSuccess})
	if got := r.Query(Filter{}).Total; got != 1 || !r.Stats().Enabled {
		t.Fatalf("memory-only fallback failed: %+v", r.Stats())
	}
}
