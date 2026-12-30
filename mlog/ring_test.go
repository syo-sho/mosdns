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
	"strings"
	"testing"
)

func TestNewLoggerCapturesOnce(t *testing.T) {
	lg, err := NewLogger(LogConfig{Level: "info"})
	if err != nil {
		t.Fatal(err)
	}
	const marker = "webui-single-capture-marker"
	before, _ := QueryLogs("", MaxLogEntries)
	lg.Info(marker)
	after, _ := QueryLogs("", MaxLogEntries)
	count := 0
	for _, e := range after {
		if strings.Contains(e.Message, marker) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("log line captured %d times, want 1 (before=%d, after=%d)", count, len(before), len(after))
	}
}

func TestParseLogLine(t *testing.T) {
	tests := []struct {
		line  string
		level string
		msg   string
	}{
		{`2026-12-30T10:00:00Z	WARN	something happened`, "WARN", "something happened"},
		{`{"level":"error","ts":"2026-12-30T10:00:00Z","msg":"failed"}`, "ERROR", "failed"},
		{"plain line", "INFO", "plain line"},
	}
	for _, tt := range tests {
		e := parseLogLine(tt.line)
		if e.Level != tt.level || e.Message != tt.msg {
			t.Errorf("parseLogLine(%q) = %+v, want level=%q msg=%q", tt.line, e, tt.level, tt.msg)
		}
	}
}
