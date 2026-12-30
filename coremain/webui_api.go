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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/IrineSistiana/mosdns/v5/mlog"
	"github.com/go-viper/mapstructure/v2"
	"github.com/miekg/dns"
	"github.com/spf13/viper"
)

const maxConfigBodyBytes = 4 << 20 // 4 MiB

var sensitivePatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)("(?:password|passwd|token|secret|api[_-]?key|authorization)"\s*:\s*")[^"]*(")`),
	regexp.MustCompile(`(?i)((?:password|passwd|token|secret|api[_-]?key)\s*[:=]\s*)[^\s,;&]+`),
	regexp.MustCompile(`(?i)(\bBearer\s+)[A-Za-z0-9._~+/-]+=*`),
	regexp.MustCompile(`(?i)(\bBasic\s+)[A-Za-z0-9+/]+=*`),
	regexp.MustCompile(`(?i)([?&](?:token|password|passwd|secret|api_key)=)[^&\s]+`),
}

// redactSensitive masks common credential patterns in log lines.
func redactSensitive(s string) string {
	for _, re := range sensitivePatterns {
		s = re.ReplaceAllString(s, "${1}[REDACTED]${2}")
	}
	return s
}

type webuiAPI struct {
	m       *Mosdns
	cfg     WebUIConfig // validated
	workDir string
}

type webuiListenInfo struct {
	APIHTTP    string               `json:"api_http,omitempty"`
	WebUI      string               `json:"webui,omitempty"`
	DNSServers []webuiDNSServerInfo `json:"dns_servers"`
}

type webuiDNSServerInfo struct {
	Tag    string `json:"tag"`
	Type   string `json:"type"`
	Listen string `json:"listen"`
}

type webuiAccessInfo struct {
	AuthEnabled      bool `json:"auth_enabled"`
	AllowWriteConfig bool `json:"allow_write_config"`
	HistoryBackups   int  `json:"history_backups"`
}

type webuiStatusResponse struct {
	Version       string          `json:"version"`
	StartTime     string          `json:"start_time"`
	UptimeSeconds int64           `json:"uptime_seconds"`
	WorkDir       string          `json:"work_dir"`
	ConfigFile    string          `json:"config_file,omitempty"`
	Listen        webuiListenInfo `json:"listen"`
	WebUI         webuiAccessInfo `json:"webui"`
}

type webuiLogsResponse struct {
	Level   string          `json:"level"`
	Tail    int             `json:"tail"`
	Total   int             `json:"total"`
	Entries []mlog.LogEntry `json:"entries"`
}

type webuiConfigPutRequest struct {
	Path         string `json:"path"`
	Content      string `json:"content"`
	ValidateOnly bool   `json:"validate_only"`
}

type webuiBackupInfo struct {
	Revision int    `json:"revision"`
	Size     int64  `json:"size"`
	ModTime  string `json:"mod_time"`
}

type webuiConfigResponse struct {
	Path           string            `json:"path"`
	Content        string            `json:"content"`
	Size           int64             `json:"size"`
	IsMain         bool              `json:"is_main"`
	Backups        []webuiBackupInfo `json:"backups"`
	RequiresReload bool              `json:"requires_reload,omitempty"`
	Message        string            `json:"message,omitempty"`
}

type webuiRollbackRequest struct {
	Path     string `json:"path"`
	Revision int    `json:"revision"`
}

type webuiDNSQueryRequest struct {
	Domain      string `json:"domain"`
	Type        string `json:"type"`
	TimeoutMS   int    `json:"timeout_ms"`
	Plugin      string `json:"plugin"`
	Upstream    string `json:"upstream"`
	UpstreamTag string `json:"upstream_tag"`
}

func (a *webuiAPI) handleStatus(w http.ResponseWriter, req *http.Request) {
	resp := webuiStatusResponse{
		Version:       Version,
		StartTime:     processStartTime.Format(time.RFC3339),
		UptimeSeconds: int64(time.Since(processStartTime).Seconds()),
		WorkDir:       a.workDir,
		WebUI: webuiAccessInfo{
			AuthEnabled:      a.cfg.HasAuth(),
			AllowWriteConfig: a.cfg.AllowWriteConfig,
			HistoryBackups:   a.cfg.HistoryBackups,
		},
		Listen: webuiListenInfo{
			DNSServers: make([]webuiDNSServerInfo, 0),
		},
	}
	if a.m != nil {
		if a.m.cfg != nil {
			resp.Listen.APIHTTP = a.m.cfg.API.HTTP
		}
		resp.ConfigFile = a.mainConfigDisplayPath()
		for _, pc := range a.m.pluginConfigs {
			switch pc.Type {
			case "udp_server", "tcp_server", "http_server", "quic_server":
				args, ok := pc.Args.(map[string]any)
				if !ok {
					continue
				}
				listen, _ := args["listen"].(string)
				if listen != "" {
					resp.Listen.DNSServers = append(resp.Listen.DNSServers, webuiDNSServerInfo{
						Tag: pc.Tag, Type: pc.Type, Listen: listen,
					})
				}
			}
		}
	}
	resp.Listen.WebUI = a.cfg.Listen
	writeWebUIJSON(w, http.StatusOK, resp)
}

func (a *webuiAPI) handleLogs(w http.ResponseWriter, req *http.Request) {
	level := strings.ToUpper(strings.TrimSpace(req.URL.Query().Get("level")))
	if level != "" && !mlog.IsKnownLogLevel(level) {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_level", "unsupported log level")
		return
	}
	tail := 100
	if s := req.URL.Query().Get("tail"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n <= 0 || n > mlog.MaxLogEntries {
			writeWebUIJSONError(w, http.StatusBadRequest, "invalid_tail", fmt.Sprintf("tail must be between 1 and %d", mlog.MaxLogEntries))
			return
		}
		tail = n
	}
	entries, total := mlog.QueryLogs(level, tail)
	out := make([]mlog.LogEntry, len(entries))
	for i, e := range entries {
		e.Message = redactSensitive(e.Message)
		out[i] = e
	}
	writeWebUIJSON(w, http.StatusOK, webuiLogsResponse{
		Level:   level,
		Tail:    tail,
		Total:   total,
		Entries: out,
	})
}

func (a *webuiAPI) handleGetConfig(w http.ResponseWriter, req *http.Request) {
	rel := req.URL.Query().Get("path")
	if rel == "" {
		rel = a.mainConfigRelPath()
	}
	abs, err := safeConfigPath(a.workDir, rel)
	if err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		if os.IsNotExist(err) {
			writeWebUIJSONError(w, http.StatusNotFound, "file_not_found", "config file not found")
			return
		}
		writeWebUIJSONError(w, http.StatusInternalServerError, "read_failed", "failed to read config file")
		return
	}
	writeWebUIJSON(w, http.StatusOK, webuiConfigResponse{
		Path:    a.relPath(abs),
		Content: string(data),
		Size:    int64(len(data)),
		IsMain:  a.isMainConfig(abs),
		Backups: listBackups(abs, a.cfg.HistoryBackups),
	})
}

func (a *webuiAPI) handlePutConfig(w http.ResponseWriter, req *http.Request) {
	var payload webuiConfigPutRequest
	if !decodeWebUIJSON(w, req, &payload) {
		return
	}
	if !payload.ValidateOnly && !a.cfg.AllowWriteConfig {
		writeWebUIJSONError(w, http.StatusForbidden, "config_write_disabled", "webui.allow_write_config is disabled")
		return
	}
	rel := payload.Path
	if rel == "" {
		rel = a.mainConfigRelPath()
	}
	abs, err := safeConfigPath(a.workDir, rel)
	if err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	isMain := a.isMainConfig(abs)
	data := []byte(payload.Content)
	if isMain && len(bytes.TrimSpace(data)) == 0 {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_config", "main config must not be empty")
		return
	}
	if err := validateConfigData(abs, data, isMain); err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_config", err.Error())
		return
	}
	if payload.ValidateOnly {
		writeWebUIJSON(w, http.StatusOK, map[string]any{
			"valid":   true,
			"path":    a.relPath(abs),
			"is_main": isMain,
		})
		return
	}
	backups := a.cfg.HistoryBackups
	if err := atomicWriteFile(abs, data, backups); err != nil {
		writeWebUIJSONError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	writeWebUIJSON(w, http.StatusOK, webuiConfigResponse{
		Path:           a.relPath(abs),
		Size:           int64(len(data)),
		IsMain:         isMain,
		Backups:        listBackups(abs, backups),
		RequiresReload: true,
		Message:        "文件已原子保存；mosdns v5 不支持无损热重载，需通过外部托管执行受控重启后生效",
	})
}

func (a *webuiAPI) handleRollback(w http.ResponseWriter, req *http.Request) {
	if !a.cfg.AllowWriteConfig {
		writeWebUIJSONError(w, http.StatusForbidden, "config_write_disabled", "webui.allow_write_config is disabled")
		return
	}
	var payload webuiRollbackRequest
	if !decodeWebUIJSON(w, req, &payload) {
		return
	}
	rel := payload.Path
	if rel == "" {
		rel = a.mainConfigRelPath()
	}
	abs, err := safeConfigPath(a.workDir, rel)
	if err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	rev := payload.Revision
	if rev == 0 {
		rev = 1
	}
	if rev < 1 || rev > a.cfg.HistoryBackups {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_revision", fmt.Sprintf("revision must be between 1 and %d", a.cfg.HistoryBackups))
		return
	}
	backupPath := fmt.Sprintf("%s.bak.%d", abs, rev)
	if _, err := safeConfigPath(a.workDir, a.relPath(backupPath)); err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_path", err.Error())
		return
	}
	data, err := os.ReadFile(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			writeWebUIJSONError(w, http.StatusNotFound, "backup_not_found", "requested backup revision does not exist")
			return
		}
		writeWebUIJSONError(w, http.StatusInternalServerError, "read_failed", "failed to read backup file")
		return
	}
	if err := validateConfigData(abs, data, a.isMainConfig(abs)); err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_backup", err.Error())
		return
	}
	// Rollback does not rotate backups, so previous revisions remain available.
	if err := atomicWriteFile(abs, data, 0); err != nil {
		writeWebUIJSONError(w, http.StatusInternalServerError, "write_failed", err.Error())
		return
	}
	writeWebUIJSON(w, http.StatusOK, map[string]any{
		"status":          "rolled_back",
		"path":            a.relPath(abs),
		"revision":        rev,
		"requires_reload": true,
		"message":         "备份已写回磁盘（未轮转备份历史）；需通过外部托管执行受控重启后生效",
	})
}

func (a *webuiAPI) handleReload(w http.ResponseWriter, req *http.Request) {
	writeWebUIJSON(w, http.StatusNotImplemented, webuiErrorResponse{
		Error:           "mosdns v5 does not support lossless hot reload",
		Code:            "reload_not_supported",
		Hint:            "请通过外部进程管理器执行受控重启（例如 systemctl restart mosdns、docker restart <container> 或 supervisorctl restart mosdns）；如需回退配置，可先调用 POST /api/v1/config/rollback 再重启。",
		RestartRequired: true,
	})
}

func (a *webuiAPI) handleDNSQuery(w http.ResponseWriter, req *http.Request) {
	var payload webuiDNSQueryRequest
	if !decodeWebUIJSON(w, req, &payload) {
		return
	}
	domain := strings.TrimSuffix(strings.TrimSpace(payload.Domain), ".")
	if !validWebUIDomain(domain) {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_domain", "invalid domain name")
		return
	}
	qtype := strings.ToUpper(strings.TrimSpace(payload.Type))
	if qtype == "" {
		qtype = "A"
	}
	if _, ok := dns.StringToType[qtype]; !ok {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_qtype", "unsupported DNS record type")
		return
	}
	timeoutMS := payload.TimeoutMS
	if timeoutMS == 0 {
		timeoutMS = 5000
	}
	if timeoutMS < 100 || timeoutMS > 30000 {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_timeout", "timeout_ms must be between 100 and 30000")
		return
	}
	if payload.Plugin != "" && payload.Upstream != "" {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_target", "plugin and upstream cannot be set together")
		return
	}
	if payload.UpstreamTag != "" && payload.Plugin == "" {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_target", "upstream_tag requires plugin")
		return
	}
	querier := getDNSQuerier()
	if querier == nil {
		writeWebUIJSONError(w, http.StatusNotImplemented, "dns_query_unavailable", "DNS query executor is not registered")
		return
	}
	result, err := querier.Query(req.Context(), a.m, DNSQueryRequest{
		Domain:      domain,
		Type:        qtype,
		Timeout:     time.Duration(timeoutMS) * time.Millisecond,
		Plugin:      strings.TrimSpace(payload.Plugin),
		Upstream:    strings.TrimSpace(payload.Upstream),
		UpstreamTag: strings.TrimSpace(payload.UpstreamTag),
	})
	if err != nil {
		writeWebUIJSONError(w, http.StatusBadGateway, "dns_query_failed", err.Error())
		return
	}
	writeWebUIJSON(w, http.StatusOK, result)
}

func validWebUIDomain(d string) bool {
	if len(d) == 0 || len(d) > 253 {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '*') {
				return false
			}
		}
	}
	return true
}

func decodeWebUIJSON(w http.ResponseWriter, req *http.Request, dst any) bool {
	data, err := io.ReadAll(io.LimitReader(req.Body, maxConfigBodyBytes+1))
	if err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return false
	}
	if len(data) > maxConfigBodyBytes {
		writeWebUIJSONError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "request body too large")
		return false
	}
	if err := json.Unmarshal(data, dst); err != nil {
		writeWebUIJSONError(w, http.StatusBadRequest, "invalid_json", "invalid JSON body")
		return false
	}
	return true
}

// mainConfigRelPath returns a writable path relative to workDir for the main
// config. If the startup config lives outside workDir, it falls back to the
// default "config.yaml" so path validation is never bypassed.
func (a *webuiAPI) mainConfigRelPath() string {
	if a.m != nil && a.m.mainCfgFile != "" {
		if rel, err := filepath.Rel(a.workDir, a.m.mainCfgFile); err == nil {
			slashRel := filepath.ToSlash(rel)
			if !strings.HasPrefix(slashRel, "../") && !strings.HasPrefix(slashRel, "/") && !filepath.IsAbs(rel) {
				return slashRel
			}
		}
	}
	return "config.yaml"
}

func (a *webuiAPI) mainConfigDisplayPath() string {
	if a.m != nil && a.m.mainCfgFile != "" {
		if rel, err := filepath.Rel(a.workDir, a.m.mainCfgFile); err == nil {
			slashRel := filepath.ToSlash(rel)
			if !strings.HasPrefix(slashRel, "../") && !filepath.IsAbs(rel) {
				return slashRel
			}
		}
		return a.m.mainCfgFile
	}
	return a.mainConfigRelPath()
}

func (a *webuiAPI) relPath(abs string) string {
	rel, err := filepath.Rel(a.workDir, abs)
	if err != nil {
		return abs
	}
	return filepath.ToSlash(rel)
}

func (a *webuiAPI) isMainConfig(abs string) bool {
	mainAbs := filepath.Join(a.workDir, a.mainConfigRelPath())
	if os.PathSeparator == '\\' {
		return strings.EqualFold(filepath.Clean(abs), filepath.Clean(mainAbs))
	}
	return filepath.Clean(abs) == filepath.Clean(mainAbs)
}

// safeConfigPath resolves rel inside workDir and rejects absolute paths,
// traversal segments and symlink escapes.
func safeConfigPath(workDir, rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) {
		return "", errors.New("empty or invalid path")
	}
	slashPath := strings.ReplaceAll(rel, `\`, `/`)
	if strings.HasPrefix(slashPath, "/") || filepath.IsAbs(rel) ||
		(len(slashPath) >= 2 && slashPath[1] == ':' && ((slashPath[0] >= 'a' && slashPath[0] <= 'z') || (slashPath[0] >= 'A' && slashPath[0] <= 'Z'))) {
		return "", errors.New("absolute path is not allowed")
	}
	for _, seg := range strings.Split(slashPath, "/") {
		if seg == ".git" {
			return "", errors.New("path inside .git is not allowed")
		}
	}

	root, err := filepath.Abs(workDir)
	if err != nil {
		return "", err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	target := filepath.Join(root, filepath.FromSlash(slashPath))
	if !isWithinDir(root, target) {
		return "", errors.New("path escapes working directory")
	}
	resolved, err := resolveExistingAncestor(target)
	if err != nil {
		return "", err
	}
	if !isWithinDir(root, resolved) {
		return "", errors.New("path escapes working directory via symlink")
	}
	return target, nil
}

func isWithinDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel)
}

// resolveExistingAncestor resolves symlinks on the deepest existing path
// component and appends the remaining non-existing components.
func resolveExistingAncestor(path string) (string, error) {
	cur := path
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, err := filepath.EvalSymlinks(cur)
			if err != nil {
				return "", err
			}
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		} else if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return path, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// validateConfigData checks syntax before a config/rule file is written.
func validateConfigData(path string, data []byte, isMain bool) error {
	ext := strings.ToLower(filepath.Ext(path))
	if isMain || ext == ".yaml" || ext == ".yml" {
		if len(bytes.TrimSpace(data)) == 0 {
			return errors.New("yaml config must not be empty")
		}
		v := viper.New()
		v.SetConfigType("yaml")
		if err := v.ReadConfig(bytes.NewReader(data)); err != nil {
			return fmt.Errorf("invalid yaml: %w", err)
		}
		if isMain {
			cfg := new(Config)
			if err := v.Unmarshal(cfg, func(dc *mapstructure.DecoderConfig) {
				dc.ErrorUnused = true
				dc.TagName = "yaml"
				dc.WeaklyTypedInput = true
			}); err != nil {
				return fmt.Errorf("invalid main config: %w", err)
			}
			if err := cfg.WebUI.Validate(); err != nil {
				return fmt.Errorf("invalid webui config: %w", err)
			}
		}
		return nil
	}
	if ext == ".json" {
		if !json.Valid(data) {
			return errors.New("invalid json")
		}
		return nil
	}
	if !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		return errors.New("invalid text content")
	}
	return nil
}

// atomicWriteFile writes data via a temp file in the same directory, rotates up
// to backups numbered copies of the existing target, then renames into place.
func atomicWriteFile(path string, data []byte, backups int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".mosdns-write-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if backups > 0 {
		if _, err := os.Stat(path); err == nil {
			if err := rotateBackups(path, backups); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func rotateBackups(path string, backups int) error {
	for i := backups; i >= 2; i-- {
		src := fmt.Sprintf("%s.bak.%d", path, i-1)
		dst := fmt.Sprintf("%s.bak.%d", path, i)
		if err := os.Rename(src, dst); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
	}
	return os.Rename(path, path+".bak.1")
}

func listBackups(path string, max int) []webuiBackupInfo {
	out := make([]webuiBackupInfo, 0)
	if max <= 0 {
		return out
	}
	for i := 1; i <= max; i++ {
		info, err := os.Stat(fmt.Sprintf("%s.bak.%d", path, i))
		if err != nil {
			continue
		}
		out = append(out, webuiBackupInfo{
			Revision: i,
			Size:     info.Size(),
			ModTime:  info.ModTime().Format(time.RFC3339),
		})
	}
	return out
}
