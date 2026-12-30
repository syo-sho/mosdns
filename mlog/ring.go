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

package mlog

import (
	"encoding/json"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap/zapcore"
)

// MaxLogEntries is the capacity of the in-memory log ring buffer.
const MaxLogEntries = 1000

// LogEntry is a captured log record.
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

var logRing struct {
	sync.Mutex
	entries []LogEntry
}

// captureSyncer tees written log lines into the ring buffer.
type captureSyncer struct {
	zapcore.WriteSyncer
}

func (s *captureSyncer) Write(p []byte) (int, error) {
	RecordLogLine(string(p))
	return s.WriteSyncer.Write(p)
}

// QueryLogs returns up to tail entries matching level (empty means all levels)
// and the total number of matching entries.
func QueryLogs(level string, tail int) ([]LogEntry, int) {
	level = strings.ToUpper(level)
	if tail <= 0 {
		tail = 100
	}
	if tail > MaxLogEntries {
		tail = MaxLogEntries
	}

	logRing.Lock()
	defer logRing.Unlock()

	var matched []LogEntry
	for _, e := range logRing.entries {
		if level == "" || e.Level == level {
			matched = append(matched, e)
		}
	}
	total := len(matched)
	if len(matched) > tail {
		matched = matched[len(matched)-tail:]
	}
	out := make([]LogEntry, len(matched))
	copy(out, matched)
	return out, total
}

// RecordLogLine appends a raw log line to the in-memory ring buffer.
func RecordLogLine(line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	e := parseLogLine(line)
	logRing.Lock()
	if len(logRing.entries) >= MaxLogEntries {
		copy(logRing.entries, logRing.entries[1:])
		logRing.entries[len(logRing.entries)-1] = e
	} else {
		logRing.entries = append(logRing.entries, e)
	}
	logRing.Unlock()
}

func parseLogLine(line string) LogEntry {
	now := time.Now().Format(time.RFC3339)
	// Production JSON encoder: {"level":"info","ts":...,"msg":"..."}
	if strings.HasPrefix(line, "{") {
		var obj struct {
			Level string `json:"level"`
			Time  string `json:"ts"`
			Msg   string `json:"msg"`
		}
		if err := json.Unmarshal([]byte(line), &obj); err == nil {
			ts := now
			if obj.Time != "" {
				ts = obj.Time
			}
			return LogEntry{Time: ts, Level: normalizeLogLevel(obj.Level), Message: obj.Msg}
		}
	}
	// Development console encoder: <time>\t<LEVEL>\t<message>
	parts := strings.SplitN(line, "\t", 3)
	if len(parts) >= 2 && IsKnownLogLevel(parts[1]) {
		msg := ""
		if len(parts) == 3 {
			msg = parts[2]
		}
		return LogEntry{Time: parts[0], Level: normalizeLogLevel(parts[1]), Message: msg}
	}
	return LogEntry{Time: now, Level: "INFO", Message: line}
}

func normalizeLogLevel(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if IsKnownLogLevel(s) {
		return s
	}
	if s == "WARNING" {
		return "WARN"
	}
	return "INFO"
}

// IsKnownLogLevel reports whether s is a recognized zap log level.
func IsKnownLogLevel(s string) bool {
	switch s {
	case "DEBUG", "INFO", "WARN", "ERROR", "DPANIC", "PANIC", "FATAL":
		return true
	default:
		return false
	}
}
