# Changelog

## [v2.0.0] - 2026-12-04

### Added
- 统一双目标 CloudflareST 优选同步引擎：一次测速同时分发至 **Match-Router (MR)** 与 **WispBoo (WB)**，双目标独立启停、独立校验、独立回滚。
- 零外部依赖的单页自包含 WebUI（纯 Python 标准库提供 HTTP 服务，默认监听 `:8765`，浅/深双主题自适应）：
  - 总览看板、实时进度条、增量日志流与重启游标感知；
  - 一键 `Dry-Run` 试跑、立即优选并同步、仅重推当前生效 IP（改域名免重测）；
  - 公共 / MR 专属 / WB 专属三分组域名管理（标签视图与批量文本视图切换，自动去重并拦截通配符）；
  - MR / WispBoo 连通性探测（WispBoo 支持免鉴权、Bearer Key、账密 Cookie 三种认证）；
  - 历史执行快照与一键回滚，可选 WebUI 访问密码与同源写校验。
- WispBoo `/api/v1/atom/rewrite` Read-Modify-Write 安全合并引擎：完整校验并保留非目标规则（内容与顺序），自动清理目标重复旧行，强制校验单条 16 IP 上限，写入异常仅在内容确认一致时安全回滚。
- Match-Router `/api/v1/dns/hosts` 完整闭环：写前记录意图与 `pending_apply` 状态，重载期间容忍暂态 503 重试，失败逐项对账回滚。
- 支持 `linux/amd64` 与 `linux/arm64` 多架构 Docker 镜像（基于 `python:3.12-alpine` + 官方 `XIU2/CloudflareSpeedTest`）。
- 完整自动化单元测试与故障注入回归套件（`tests/test_cfst_sync.py`）。
