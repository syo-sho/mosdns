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

package coremain

import (
	"embed"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/IrineSistiana/mosdns/v5/pkg/querylog"
	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
)

//go:embed webui_assets/*
var webuiAssets embed.FS

func serveWebUIAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		data, err := webuiAssets.ReadFile("webui_assets/" + name)
		if err != nil {
			writeWebUIJSONError(w, http.StatusInternalServerError, "asset_missing", "embedded UI asset not found")
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(data)
	}
}

// newWebUIRouter builds the chi router for the Web UI, with security headers,
// authentication and unified JSON error handlers applied to all routes.
func newWebUIRouter(cfg WebUIConfig, m *Mosdns) *chi.Mux {
	workDir, _ := os.Getwd()
	api := &webuiAPI{m: m, cfg: cfg, workDir: workDir}
	r := chi.NewRouter()
	r.Use(webuiSecurityHeaders)
	r.Use(webuiAuthMiddleware(cfg))
	r.NotFound(func(w http.ResponseWriter, req *http.Request) {
		writeWebUIJSONError(w, http.StatusNotFound, "not_found", "endpoint not found")
	})
	r.MethodNotAllowed(func(w http.ResponseWriter, req *http.Request) {
		writeWebUIJSONError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
	})

	r.Method(http.MethodGet, "/api/status", http.HandlerFunc(api.handleStatus))
	r.Method(http.MethodGet, "/", serveWebUIAsset("index.html", "text/html; charset=utf-8"))
	r.Method(http.MethodGet, "/index.html", serveWebUIAsset("index.html", "text/html; charset=utf-8"))
	r.Method(http.MethodGet, "/app.js", serveWebUIAsset("app.js", "application/javascript; charset=utf-8"))
	r.Method(http.MethodGet, "/style.css", serveWebUIAsset("style.css", "text/css; charset=utf-8"))
	r.Route("/api/v1", func(r chi.Router) {
		r.Get("/status", api.handleStatus)
		r.Get("/logs", api.handleLogs)
		r.Get("/config", api.handleGetConfig)
		r.Put("/config", api.handlePutConfig)
		r.Post("/config/rollback", api.handleRollback)
		r.Post("/reload", api.handleReload)
		r.Post("/dns-query", api.handleDNSQuery)
		r.Get("/queries", api.handleGetQueries)
		r.Get("/queries/stream", api.handleQueriesStream)
		r.Delete("/queries", api.handleClearQueries)
		r.Post("/queries/clear", api.handleClearQueries)
	})
	return r
}

// initWebUI starts the optional Web UI server if enabled in the config.
// It must be called after all plugins have been loaded.
func (m *Mosdns) initWebUI(cfg WebUIConfig) error {
	if !cfg.Enable {
		// Web UI disabled: ensure no query log capture remains active.
		return querylog.Global().Configure(querylog.Config{})
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if cfg.QueryLog.Enable && cfg.QueryLog.Persist.Enable {
		workDir, err := os.Getwd()
		if err != nil {
			return fmt.Errorf("failed to get working directory: %w", err)
		}
		dir, err := safeConfigPath(workDir, cfg.QueryLog.Persist.Dir)
		if err != nil {
			return fmt.Errorf("webui.query_log.persist.dir %q: %w", cfg.QueryLog.Persist.Dir, err)
		}
		cfg.QueryLog.PersistDir = dir
	}
	if err := querylog.Global().Configure(cfg.QueryLog); err != nil {
		return err
	}
	m.sc.Attach(func(done func(), closeSignal <-chan struct{}) {
		defer done()
		<-closeSignal
		querylog.Global().Stop()
	})

	// Bind synchronously so a bad listen address fails startup immediately.
	l, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("failed to listen webui addr %q: %w", cfg.Listen, err)
	}

	srv := &http.Server{
		Handler:           newWebUIRouter(cfg, m),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	m.sc.Attach(func(done func(), closeSignal <-chan struct{}) {
		defer done()
		defer l.Close()
		errChan := make(chan error, 1)
		go func() {
			m.logger.Info("starting webui http server", zap.String("addr", cfg.Listen))
			errChan <- srv.Serve(l)
		}()
		select {
		case err := <-errChan:
			if err != nil && err != http.ErrServerClosed {
				m.sc.SendCloseSignal(err)
			}
		case <-closeSignal:
			_ = srv.Close()
		}
	})
	return nil
}
