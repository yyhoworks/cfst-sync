# CFST Sync

轻量级 **CloudflareST** 优选与多网关自动同步控制台，一次测速同时推送至 **Match-Router (MR)** 与 **WispBoo (WB)**，内置零依赖自包含 WebUI（纯 Python 标准库，无 Node/数据库/外部 CDN 依赖，轻松运行在 128 MB 内存容器内）。

## 核心特性

- **单次测速、双目标分发**
  - 调用官方 [XIU2/CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest) 优选 IP（支持 `IPv4` / `IPv6` / `双栈`），结果同步下发到已启用的 Match-Router 与 WispBoo。
  - 双目标完全解耦：可按需单独启用其中任意一个，单个目标失败不影响另一个，各自独立校验与回滚。
- **WispBoo 规则保护（Read-Modify-Write）**
  - 对接 WispBoo `/api/v1/atom/rewrite`（支持 **免鉴权** / **Bearer Key (`atom_auth.json`)** / **账号密码 Cookie 登录**）。
  - 严格保留所有非目标规则（如 `domain:` 内网泛解析、`keyword:`、`regexp:` 及其他手工重写）的**内容与顺序**，仅替换或追加清单内域名的 `full:<domain> ip1,ip2,...` 行。
  - 原子写入后自动触发 WispBoo 全局 DNS 缓存清理，无需重启代理内核、不断流。
- **Match-Router 完整闭环**
  - 对接 `/api/v1/dns/hosts`、`/api/v1/dns/cache`、`/api/v1/proxy/service/reload` 与 `/api/v1/proxy/service/status`。
  - 支持写前记录意图、重载期间暂态 503 自动重试、回读一致性校验与失败逐项对账回滚。
- **内置极简 WebUI（默认端口 `8765`）**
  - 浅色 / 深色双主题，无需再手动编辑 `docker-compose.yml` 里的超长环境变量与明文 Token；
  - 一键 **试跑 (Dry-Run)**、**立即优选并同步**、**仅重推当前 IP**（新增域名免重测）、**测试连接**；
  - 公共 / MR 专属 / WB 专属三分组域名管理（标签视图 + 批量文本编辑，自动去重并拦截通配符）；
  - 历史优选批次记录与一键回滚；
  - 安全保护：可选 WebUI 访问密码（PBKDF2 哈希 + 会话密钥轮换）、跨站写请求同源校验、目标凭据绑定 `(scheme, host, port)` 防跨主机泄露。

## 快速部署

### 1. Docker Compose（通用 Linux / 群晖 NAS）

复制模板并启动：

```bash
cp docker-compose.example.yml docker-compose.yml
docker compose up -d
```

启动后浏览器访问 `http://<宿主机IP>:8765` 即可在 WebUI 中配置网关地址、凭据与域名清单（配置原子持久化在 `./data/config.json`，权限 `0600`）。

> **网络提示**：建议将本容器运行在**直连宽带**的宿主机上（例如 NAS 或主路由旁独立宿主机），避免将 `CloudflareST` 的测速流量导入代理链路导致测速结果失真。

### 2. 群晖 Container Manager

1. 在群晖新建目录（例如 `/volume1/docker/cfst-sync`），放入 `docker-compose.yml`（可直接使用 `ghcr.io/yyhoworks/cfst-sync:latest` 镜像，或连同 `Dockerfile`、`app/` 一起上传本地构建）。
2. 在 Container Manager → 项目 中新建项目指向该目录并启动。
3. 访问 `http://<群晖IP>:8765`，在「网关目标」中测试连接通过后，先点「试跑 (Dry-Run)」确认候选 IP，再点「立即优选并同步」。

## 环境变量说明

所有环境变量仅在首次初始化（`/data/config.json` 尚不存在）时作为初始种子导入；生成 `config.json` 后以 WebUI 配置为准。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `DATA_DIR` | `/data` | 持久化配置、状态与历史目录 |
| `UI_HOST` / `UI_PORT` | `0.0.0.0` / `8765` | WebUI 监听地址与端口 |
| `UI_PASSWORD` | 空（免密） | 可选初始 WebUI 访问密码 |
| `UI_COOKIE_SECURE` | `0` | 设为 `1` 强制会话 Cookie 附带 `Secure`（HTTPS 反代时推荐） |
| `MR_ENABLED` / `MR_URL` / `MR_TOKEN` | `0` / - / - | Match-Router 开关、地址与 admin 令牌 |
| `WB_ENABLED` / `WB_URL` / `WB_AUTH_MODE` | `0` / - / `bearer` | WispBoo 开关、地址与认证模式（`none` / `bearer` / `login`） |
| `WB_BEARER_KEY` / `WB_USERNAME` / `WB_PASSWORD` | 空 | WispBoo `atom_auth.json` 的 `key` 或登录账密 |
| `TARGET_DOMAINS` / `MR_ONLY_DOMAINS` / `WB_ONLY_DOMAINS` | 空 | 逗号分隔的初始目标域名清单（自动过滤通配符） |
| `IP_STACK` | `v4` | 测速协议栈：`v4` / `v6` / `dual` |
| `TOP_N` / `MIN_IPS` | `3` / `2` | 选取优选 IP 数与最低安全下限 |
| `INTERVAL_SECONDS` | `604800` | 自动优选周期（秒，默认 7 天，`0` 为仅手动） |
| `RUN_ON_STARTUP` / `DRY_RUN` | `1` / `0` | 首次启动是否立即计划运行 / 默认是否 Dry-Run |
| `RUN_ONCE` | `0` | 设为 `1` 进入无 WebUI 单次 CLI 执行模式 |

## 本地开发与测试

```bash
# 运行完整单元测试与故障注入回归套件
python -m unittest discover -s tests -v

# 本地直接启动 WebUI（免 Docker）
DATA_DIR=./data UI_PORT=8765 python -m app.main
```

## 开源许可与致谢

- 本项目基于 [MIT License](LICENSE) 开源。
- 测速内核采用 [XIU2/CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest)。
