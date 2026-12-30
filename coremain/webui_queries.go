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
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/querylog"
)

const sseHeartbeat = 15 * time.Second

// handleGetQueries serves GET /api/v1/queries with pagination and filters.
func (a *webuiAPI) handleGetQueries(w http.ResponseWriter, req *http.Request) {
	q := req.URL.Query()
	source := q.Get("source")
	switch source {
	case "", "memory", "disk", "all":
	default:
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_source", "source must be memory, disk or all")
		return
	}
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	res := querylog.Global().Query(querylog.Filter{
		QName:    q.Get("qname"),
		Client:   q.Get("client"),
		QType:    q.Get("type"),
		Rcode:    q.Get("rcode"),
		Keyword:  q.Get("q"),
		Source:   source,
		Page:     page,
		PageSize: pageSize,
	})
	writeWebUIJSON(w, http.StatusOK, res)
}

// handleQueriesStream serves GET /api/v1/queries/stream as SSE.
// Events: `query` (querylog.Entry), `stats` (querylog.Stats).
func (a *webuiAPI) handleQueriesStream(w http.ResponseWriter, req *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeWebUIJSONError(w, http.StatusInternalServerError, "stream_unsupported", "streaming is not supported")
		return
	}
	// Clear the server WriteTimeout so long-lived SSE connections are not cut off.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	id, ch := querylog.Global().Subscribe()
	defer querylog.Global().Unsubscribe(id)

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "event: stats\ndata: %s\n\n", marshalSSE(querylog.Global().Stats()))
	flusher.Flush()

	ticker := time.NewTicker(sseHeartbeat)
	defer ticker.Stop()
	for {
		select {
		case <-req.Context().Done():
			return
		case e, open := <-ch:
			if !open {
				return
			}
			if _, err := fmt.Fprintf(w, "event: query\ndata: %s\n\n", marshalSSE(e)); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := fmt.Fprintf(w, "event: stats\ndata: %s\n\n", marshalSSE(querylog.Global().Stats())); err != nil {
				return
			}
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		}
	}
}

// handleClearQueries serves DELETE /api/v1/queries and POST /api/v1/queries/clear.
func (a *webuiAPI) handleClearQueries(w http.ResponseWriter, req *http.Request) {
	querylog.Global().Clear()
	writeWebUIJSON(w, http.StatusOK, querylog.Global().Stats())
}

func marshalSSE(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("{}")
	}
	return b
}
