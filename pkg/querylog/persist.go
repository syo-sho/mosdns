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

package querylog

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"go.uber.org/zap"
)

const (
	DefaultPersistDir            = "query_logs"
	DefaultPersistMaxSizeMB      = 100
	DefaultPersistMaxFileMB      = 10
	DefaultPersistFlushInterval  = 1000
	DefaultPersistBatchSize      = 100
	MaxPersistMaxSizeMB          = 10240
	MaxPersistMaxFileMB          = 1024
	MinPersistFlushIntervalMS    = 50
	MaxPersistFlushIntervalMS    = 60000
	MaxPersistBatchSize          = 10000
	activeLogFileName            = "querylog.jsonl"
	rotatedLogFilePrefix         = "querylog-"
	maxDiskScanEntries           = 100000
	cleanupHysteresisNumerator   = 9
	cleanupHysteresisDenominator = 10
)

// PersistConfig controls optional asynchronous JSONL disk persistence.
type PersistConfig struct {
	Enable          bool   `yaml:"enable"`
	Dir             string `yaml:"dir"`
	MaxSizeMB       int    `yaml:"max_size_mb"`
	MaxFileMB       int    `yaml:"max_file_mb"`
	FlushIntervalMS int    `yaml:"flush_interval_ms"`
	BatchSize       int    `yaml:"batch_size"`
}

// Validate applies defaults and checks bounds.
func (c *PersistConfig) Validate() error {
	if c.Dir == "" {
		c.Dir = DefaultPersistDir
	}
	if c.MaxSizeMB == 0 {
		c.MaxSizeMB = DefaultPersistMaxSizeMB
	}
	if c.MaxFileMB == 0 {
		c.MaxFileMB = DefaultPersistMaxFileMB
	}
	if c.FlushIntervalMS == 0 {
		c.FlushIntervalMS = DefaultPersistFlushInterval
	}
	if c.BatchSize == 0 {
		c.BatchSize = DefaultPersistBatchSize
	}
	if c.MaxSizeMB < 1 || c.MaxSizeMB > MaxPersistMaxSizeMB {
		return fmt.Errorf("webui.query_log.persist.max_size_mb must be between 1 and %d", MaxPersistMaxSizeMB)
	}
	if c.MaxFileMB < 1 || c.MaxFileMB > MaxPersistMaxFileMB {
		return fmt.Errorf("webui.query_log.persist.max_file_mb must be between 1 and %d", MaxPersistMaxFileMB)
	}
	if c.MaxSizeMB < c.MaxFileMB {
		return errors.New("webui.query_log.persist.max_size_mb must be >= max_file_mb")
	}
	if c.FlushIntervalMS < MinPersistFlushIntervalMS || c.FlushIntervalMS > MaxPersistFlushIntervalMS {
		return fmt.Errorf("webui.query_log.persist.flush_interval_ms must be between %d and %d",
			MinPersistFlushIntervalMS, MaxPersistFlushIntervalMS)
	}
	if c.BatchSize < 1 || c.BatchSize > MaxPersistBatchSize {
		return fmt.Errorf("webui.query_log.persist.batch_size must be between 1 and %d", MaxPersistBatchSize)
	}
	return nil
}

type diskFile struct {
	name string
	size int64
}

type diskWriter struct {
	dir          string
	maxFileBytes int64
	maxSizeBytes int64
	batchSize    int
	flushEvery   time.Duration
	ch           chan Entry
	stopCh       chan struct{}
	doneCh       chan struct{}
	onDegrade    func()
	clearSeq     atomic.Uint64 // incremented by clear() to invalidate queued/buffered events

	mu        sync.Mutex // protects file writes, rotation and cleanup
	file      *os.File
	size      int64
	rotations int
}

func newDiskWriter(dir string, cfg PersistConfig, onDegrade func()) (*diskWriter, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create query log dir %q: %w", dir, err)
	}
	// Ensure the directory is writable before starting the goroutine.
	probe, err := os.CreateTemp(dir, ".probe-*")
	if err != nil {
		return nil, fmt.Errorf("query log dir %q is not writable: %w", dir, err)
	}
	_ = probe.Close()
	_ = os.Remove(probe.Name())

	dw := &diskWriter{
		dir:          dir,
		maxFileBytes: int64(cfg.MaxFileMB) << 20,
		maxSizeBytes: int64(cfg.MaxSizeMB) << 20,
		batchSize:    cfg.BatchSize,
		flushEvery:   time.Duration(cfg.FlushIntervalMS) * time.Millisecond,
		ch:           make(chan Entry, min(max(256, cfg.BatchSize*4), 4096)),
		stopCh:       make(chan struct{}),
		doneCh:       make(chan struct{}),
		onDegrade:    onDegrade,
	}
	if err := dw.openActive(); err != nil {
		return nil, err
	}
	dw.mu.Lock()
	dw.enforceLimitLocked()
	dw.mu.Unlock()
	go dw.run()
	return dw, nil
}

func (dw *diskWriter) openActive() error {
	f, err := os.OpenFile(filepath.Join(dw.dir, activeLogFileName), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("open query log file: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return err
	}
	dw.file = f
	dw.size = info.Size()
	return nil
}

// Stop drains pending events, flushes, and closes the active file.
func (dw *diskWriter) Stop() {
	select {
	case <-dw.stopCh:
		return
	default:
		close(dw.stopCh)
	}
	select {
	case <-dw.doneCh:
	case <-time.After(3 * time.Second):
	}
}

// clear removes all persisted query log files, resets the active file and
// invalidates any events still queued or buffered in the writer goroutine.
func (dw *diskWriter) clear() {
	dw.mu.Lock()
	defer dw.mu.Unlock()
	dw.clearSeq.Add(1)
	for {
		select {
		case <-dw.ch:
		default:
			goto drained
		}
	}
drained:
	if dw.file != nil {
		_ = dw.file.Close()
		dw.file = nil
	}
	files, _ := listDiskFiles(dw.dir)
	for _, f := range files {
		_ = os.Remove(filepath.Join(dw.dir, f.name))
	}
	dw.size = 0
	dw.rotations = 0
	_ = dw.openActive()
}

func (dw *diskWriter) run() {
	defer func() {
		dw.mu.Lock()
		if dw.file != nil {
			_ = dw.file.Close()
			dw.file = nil
		}
		dw.mu.Unlock()
		close(dw.doneCh)
	}()
	ticker := time.NewTicker(dw.flushEvery)
	defer ticker.Stop()
	buf := make([]Entry, 0, dw.batchSize)
	localSeq := dw.clearSeq.Load()
	flush := func() {
		if seq := dw.clearSeq.Load(); seq != localSeq {
			localSeq = seq
			buf = buf[:0]
			return
		}
		if len(buf) == 0 {
			return
		}
		if err := dw.writeBatch(buf); err != nil {
			mlog.S().Warn("query log disk write failed, falling back to memory only", zap.Error(err))
			dw.degrade()
			buf = buf[:0]
			return
		}
		buf = buf[:0]
	}
	for {
		select {
		case <-dw.stopCh:
			for {
				select {
				case e := <-dw.ch:
					if seq := dw.clearSeq.Load(); seq != localSeq {
						localSeq = seq
						buf = buf[:0]
					}
					buf = append(buf, e)
				default:
					flush()
					return
				}
				if len(buf) >= dw.batchSize {
					flush()
				}
			}
		case e := <-dw.ch:
			if seq := dw.clearSeq.Load(); seq != localSeq {
				localSeq = seq
				buf = buf[:0]
			}
			buf = append(buf, e)
			if len(buf) >= dw.batchSize {
				flush()
			}
		case <-ticker.C:
			flush()
		}
	}
}

func (dw *diskWriter) degrade() {
	dw.mu.Lock()
	if dw.file != nil {
		_ = dw.file.Close()
		dw.file = nil
	}
	dw.mu.Unlock()
	if dw.onDegrade != nil {
		dw.onDegrade()
	}
}

func (dw *diskWriter) writeBatch(batch []Entry) error {
	dw.mu.Lock()
	defer dw.mu.Unlock()
	if dw.file == nil {
		return errors.New("query log file is closed")
	}
	for _, e := range batch {
		line, err := json.Marshal(e)
		if err != nil {
			return err
		}
		line = append(line, '\n')
		if dw.size > 0 && dw.size+int64(len(line)) > dw.maxFileBytes {
			if err := dw.rotateLocked(); err != nil {
				return err
			}
		}
		if _, err := dw.file.Write(line); err != nil {
			return err
		}
		dw.size += int64(len(line))
	}
	dw.enforceLimitLocked()
	return nil
}

func (dw *diskWriter) rotateLocked() error {
	if err := dw.file.Close(); err != nil {
		return err
	}
	dw.rotations++
	name := fmt.Sprintf("%s%s-%06d.jsonl", rotatedLogFilePrefix,
		time.Now().Format("20060102-150405000"), dw.rotations)
	if err := os.Rename(filepath.Join(dw.dir, activeLogFileName), filepath.Join(dw.dir, name)); err != nil {
		return err
	}
	return dw.openActive()
}

// enforceLimitLocked removes oldest rotated files until total size is below
// the hysteresis target (90% of max_size_mb). The active file is never deleted.
func (dw *diskWriter) enforceLimitLocked() {
	files, total := listDiskFiles(dw.dir)
	if total <= dw.maxSizeBytes {
		return
	}
	target := dw.maxSizeBytes * cleanupHysteresisNumerator / cleanupHysteresisDenominator
	for _, f := range files {
		if total <= target {
			break
		}
		if f.name == activeLogFileName {
			continue
		}
		if err := os.Remove(filepath.Join(dw.dir, f.name)); err != nil {
			mlog.S().Warn("failed to remove old query log file",
				zap.String("file", f.name), zap.Error(err))
			continue
		}
		total -= f.size
	}
}

// listDiskFiles returns query log files sorted oldest-first by name.
func listDiskFiles(dir string) ([]diskFile, int64) {
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		return nil, 0
	}
	var files []diskFile
	var total int64
	for _, de := range dirEntries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if name != activeLogFileName && !strings.HasPrefix(name, rotatedLogFilePrefix) {
			continue
		}
		if !strings.HasSuffix(name, ".jsonl") {
			continue
		}
		// DirEntry.Info() can report stale sizes for an active file that is still
		// open for writing (notably on Windows). Query the size through an open
		// handle so cleanup and stats see the real byte count.
		size, err := fileSize(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		files = append(files, diskFile{name: name, size: size})
		total += size
	}
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })
	return files, total
}

func fileSize(path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	return info.Size(), nil
}

// readDiskEntries reads recorded entries from disk, newest-first.
func readDiskEntries(dir string) ([]Entry, []diskFile, int64) {
	files, total := listDiskFiles(dir)
	// Iterate newest file first; activeLogFileName sorts after rotated files.
	out := make([]Entry, 0, 256)
	for i := len(files) - 1; i >= 0 && len(out) < maxDiskScanEntries; i-- {
		f, err := os.Open(filepath.Join(dir, files[i].name))
		if err != nil {
			continue
		}
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
		var lines []string
		for scanner.Scan() && len(out)+len(lines) < maxDiskScanEntries {
			if line := strings.TrimSpace(scanner.Text()); line != "" {
				lines = append(lines, line)
			}
		}
		_ = f.Close()
		for j := len(lines) - 1; j >= 0; j-- {
			var e Entry
			if json.Unmarshal([]byte(lines[j]), &e) == nil {
				out = append(out, e)
			}
		}
	}
	return out, files, total
}

// diskStats returns the current file count and total bytes of disk logs.
func diskStats(dir string) (int, int64) {
	files, total := listDiskFiles(dir)
	return len(files), total
}
