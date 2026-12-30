# mosdns

功能概述、配置方式、教程等，详见: [wiki](https://irine-sistiana.gitbook.io/mosdns-wiki/)

下载预编译文件、更新日志，详见: [release](https://github.com/IrineSistiana/mosdns/releases)

docker 镜像: [docker hub](https://hub.docker.com/r/irinesistiana/mosdns)

## 内置 Web UI（默认关闭）

本分支在单二进制中通过 `embed.FS` 内嵌了零构建链的轻量 Web UI，包含 5 个页面：**总览状态、日志查看、配置编辑器、DNS 测试、DNS 请求**。未配置 `webui` 段时对现有部署零影响（不监听端口、不启动额外 goroutine）。

```yaml
webui:
  enable: true                    # 默认 false
  listen: "127.0.0.1:8080"        # 缺省 127.0.0.1:8080
  allow_write_config: false       # 是否允许通过页面保存/回滚配置
  history_backups: 5              # 备份轮转数量（0..100）
  # 非本机监听必须显式配置 basic_auth_user/basic_auth_password 或 token
  # basic_auth_user: "admin"
  # basic_auth_password: "change-me"
  # token: "long-random-token"
  query_log:
    enable: true                  # 默认 false
    max_entries: 5000             # 内存环形缓冲上限，超出丢弃最旧（0..100000）
    redact_client_ip: false       # true 时 IPv4 保留 /24、IPv6 保留 /48
    redact_domain: false          # true 时域名与摘要中的域名脱敏
```

- **访问策略（fail-closed）**：无认证时仅允许本机地址监听与本机客户端；配置 `0.0.0.0:8080` 等非本机监听必须同时提供 Basic Auth 和/或 Bearer Token，否则启动失败。不信任 `X-Forwarded-For`。
- **安全响应头**：CSP（`default-src 'self'`）、`nosniff`、`X-Frame-Options: DENY`、HSTS（仅 TLS）、统一 JSON 错误；Token 存于 `sessionStorage`。
- **配置编辑器**：写前 YAML/语法校验，采用「临时文件 + 备份轮转 + rename」原子替换，路径限制在 `-d` 工作目录内并防符号链接逃逸；保存与回滚均需二次确认。mosdns v5 不支持无损热重载，`POST /api/v1/reload` 明确返回 `501 reload_not_supported` 并提示外部托管受控重启。
- **后端接口（`/api/v1/*`）**：`status`、`logs`、`config`（GET/PUT，支持 `validate_only`）、`config/rollback`、`reload`、`dns-query`、`queries`（GET/DELETE）、`queries/stream`、`queries/clear`。
- **构建与测试**：`go build` 即得含前端的单二进制，无需 Node 构建链；`go test ./...` 覆盖配置解析、鉴权、路径校验、原子写盘、回滚、日志脱敏、DNS 查询与查询记录筛选。

## 「DNS 请求」查询记录（Query Log）

在 DNS 请求处理链路 `pkg/server_handler.EntryHandler.Handle` 出口做非阻塞采集（UDP/TCP/DoT/DoH/DoQ 均覆盖，Web UI 的「DNS 测试」面板不入库），由 `cache`/`forward`/`sequence` 插件经 `query_context` 补充缓存命中、上游 Tag、sequence Tag 与耗时拆解。固定容量内存环形缓冲，超出丢弃最旧记录，重启即失；SSE 订阅者通道满时丢弃事件，不阻塞 DNS 路径。

- **记录字段**：时间戳、客户端 IP 与协议、规范化域名（去尾点与畸形 `:port` 后缀）、记录类型、RCODE、耗时、缓存命中、sequence/上游 Tag、结果摘要与完整应答记录。
- **API**：`GET /api/v1/queries`（`qname`/`client`/`type`/`rcode`/`q`/`page`/`page_size` 过滤分页与统计）、`GET /api/v1/queries/stream`（SSE `stats`/`query` 事件）、`DELETE /api/v1/queries` 或 `POST /api/v1/queries/clear`（清空缓冲与计数）。
- **紧凑表格排版**：`table-layout: fixed; width: 100%`（窄屏 `min-width: 960px` 横向滚动），顶部 4 个统计卡（总请求数、缓存命中率、平均耗时、内存缓冲）固定四等分；除「结果摘要」外全部禁折行，数字列使用 `tabular-nums`。
  - 时间：默认 `HH:mm:ss`，跨天 `MM-DD HH:mm:ss`，`title` 显示完整时间与时区。
  - 客户端：与协议列合并，右侧带 `UDP/TCP/DoH/DoT/DoQ` 徽标。
  - 类型：紧凑显示 `A → 4`、`AAAA → 6`，其余原样，`title` 保留原始类型名；筛选同时接受 `4`/`A`、`6`/`AAAA`。
  - 状态：显示 RCODE 数字码，`width: 52px`、居中、`title` 保留名称；筛选同时接受数字码与名称。
  - 耗时：右对齐，如 `80.4 ms`、`0.5 ms`、`<1 ms`。
  - 结果摘要：优先「缓存命中 / ↑上游 + 首批 IP/CNAME」，单行 `ellipsis` 截断。
- **RCODE 映射**：`NOERROR → 0`、`FORMERR → 1`、`SERVFAIL → 2`、`NXDOMAIN → 3`、`NOTIMP → 4`、`REFUSED → 5`，其余未知码原样显示。
- **详情展开**：点击任意行展开原始时间、完整域名、链路（sequence / 上游 Tag / 缓存命中）、耗时拆解（`cache_ms + upstream_ms + entry_ms`）、`代码 (名称)` 形式的状态以及完整应答记录。
