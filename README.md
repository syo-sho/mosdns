# mosdns

功能概述、配置方式、教程等，详见: [wiki](https://irine-sistiana.gitbook.io/mosdns-wiki/)

下载预编译文件、更新日志，详见: [release](https://github.com/IrineSistiana/mosdns/releases)

docker 镜像: [docker hub](https://hub.docker.com/r/irinesistiana/mosdns)

## 内置 Web UI（默认关闭）

单二进制通过 `embed.FS` 内嵌零构建链前端，含「总览状态、日志查看、配置编辑器、DNS 测试、DNS 请求」5 个页面；未配置 `webui` 时对现有部署零影响。

```yaml
webui:
  enable: true
  listen: "127.0.0.1:8080"
  allow_write_config: false       # 是否允许页面保存/回滚配置
  history_backups: 5              # 备份轮转数量（0..100）
  # 非本机监听必须配置 basic_auth_user/basic_auth_password 或 token
  # basic_auth_user: "admin"
  # basic_auth_password: "change-me"
  # token: "long-random-token"
  query_log:
    enable: true
    max_entries: 5000             # 内存环形缓冲上限（0..100000，超出丢弃最旧）
    redact_client_ip: false       # IPv4 保留 /24、IPv6 保留 /48
    redact_domain: false
    persist:                      # 可选异步落盘，默认关闭
      enable: false
      dir: "query_logs"           # 相对 -d 工作目录
      max_size_mb: 100            # 目录总大小上限（1..10240）
      max_file_mb: 10             # 单文件轮转阈值（1..1024，且 <= max_size_mb）
      flush_interval_ms: 1000     # 50..60000
      batch_size: 100             # 1..10000
```

- **安全**：无认证时仅允许本机监听与访问；非本机监听必须配置 Basic Auth 或 Bearer Token，不信任 `X-Forwarded-For`；安全响应头 + 统一 JSON 错误。
- **配置编辑器**：写前 YAML 校验，临时文件 + 备份轮转 + rename 原子替换，路径限制在 `-d` 工作目录内并防符号链接逃逸；v5 不支持无损热重载，`POST /api/v1/reload` 返回 `501 reload_not_supported`。
- **API（`/api/v1/*`）**：`status`、`logs`、`config`（GET/PUT）、`config/rollback`、`reload`、`dns-query`、`queries`（GET/DELETE）、`queries/stream`、`queries/clear`。
- **构建**：`go build` 即得含前端的单二进制；`go test ./...` 覆盖配置、鉴权、路径校验、原子写盘、DNS 查询与查询记录。

## 「DNS 请求」查询记录

在 `pkg/server_handler.EntryHandler.Handle` 出口非阻塞采集（UDP/TCP/DoT/DoH/DoQ，DNS 测试面板不入库），内存环形缓冲 + SSE 扇出，通道满即丢弃，不阻塞 DNS 路径。表格采用紧凑固定布局：协议徽标并入客户端列，类型 `A→4`/`AAAA→6`，状态显示 RCODE 数字码（`0..5`，其余原样），点击行展开完整应答、链路与耗时拆解；筛选同时兼容代码与名称。

`GET /api/v1/queries` 支持 `qname`/`client`/`type`/`rcode`/`q`/`page`/`page_size` 与 `source=memory|disk|all`（默认 `memory`）；`GET /api/v1/queries/stream` 推送 SSE；`DELETE /api/v1/queries` 或 `POST /api/v1/queries/clear` 清空内存缓冲与磁盘记录；Web UI 默认以 `source=all` 加载，重启后仍能显示历史记录。

启用 `query_log.persist` 后经带缓冲 channel 异步追加 JSONL（满队列丢弃）：`dir` 限制在 `-d` 工作目录内并防符号链接逃逸，不可写时告警并降级纯内存；单文件达 `max_file_mb` 轮转，目录超 `max_size_mb` 时按最旧文件删至 90% 阈值以下，退出时排空并关闭文件。
