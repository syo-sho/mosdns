# mosdns

功能概述、配置方式、教程等，详见: [wiki](https://irine-sistiana.gitbook.io/mosdns-wiki/)

下载预编译文件、更新日志，详见: [release](https://github.com/IrineSistiana/mosdns/releases)

docker 镜像: [docker hub](https://hub.docker.com/r/irinesistiana/mosdns)

## 内置 Web UI（默认关闭）

添加了 Web UI（默认关闭），包含「总览状态、日志查看、配置编辑器、DNS 测试、DNS 请求」5 个页面。

```yaml
webui:
  enable: true
  listen: "127.0.0.1:8080"
  allow_write_config: false      # 是否允许页面保存/回滚配置
  history_backups: 5             # 备份轮转数量（0..100）
  # 非本机监听必须配置 basic_auth_user/basic_auth_password
  # basic_auth_user: "admin"
  # basic_auth_password: "change-me"
  query_log:
    enable: true
    max_entries: 5000            # 内存环形缓冲上限（0..100000，超出丢弃最旧）
    redact_client_ip: false      # IPv4 保留 /24、IPv6 保留 /48
    persist:                     # 可选异步落盘，默认关闭
      enable: false
      dir: "query_logs"          # 相对 -d 工作目录
      max_size_mb: 100           # 目录总大小上限（1..10240）
      flush_interval_ms: 1000    # 50..60000
```

### 界面预览

![Web UI 界面预览](assets/image-20261231-103301-a4ef02e3.png)
