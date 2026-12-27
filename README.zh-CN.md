# Subgrid

[English](README.md)

**为 [Subnetra](https://github.com/jamiesun/subnetra) 覆盖网络设计的自托管控制平面与 NOC 管理控制台。**

Subgrid 采用 **Rust + 零框架服务端渲染（SSR）控制台**（无 React/Vue、无 npm 构建链），沿用 [Radix](https://github.com/talkincode/radix) 的布局骨架、双主题、双语与 Passkey 安全范式。它统一纳管本机默认 Hub、远程 Hub 集群与三类 Spoke 节点（通用主机 / 网络设备 / 边缘节点），同时严守 `subnetrad` ≤512 KB 纯 Zig 数据平面红线。

> **生产就绪控制平面（M0–M5 + 安全加固完成）。** 已落地：RFC 1918 权威 IPAM、Subnetra Hub/Spoke 配置编译器、MikroTik RouterOS `.rsc` 生成器、ChaCha20-Poly1305 链路 PSK 信封加密、Ed25519 同步/集群/备份签名验签、被动探活状态机与丢包增量根因分类器，以及 HA Pattern A/B `EpochGuard`（`subgrid-core`）；SQLite `STRICT` v8 表结构、分级 RBAC、Argon2id + WebAuthn ES256 Passkey、会话版本失效、两阶段审查确认、节点 CRUD（改名/改类型严格保留 IP 与加密 PSK）、`lan_groups`、重载与回滚快照、一次性离线配置包、RFC 8628 Device Flow 预留与释放、作用域 Pre-Auth Token、哈希化节点同步凭证、被动遥测快照、主动探测记录、远端 Hub 集群注册与单调 Epoch 栅栏、经校验的 SQLite 在线备份与灾备恢复，以及审计日志（`subgrid-store`）；独立隔离的只读主动 TCP/ICMP/PMTU 探针（`subgrid-probe`）；远端 Hub TLS 1.3 mTLS 同步代理（`subgrid-hub-agent`）；纯 TLS 1.3 控制台与集群 mTLS 监听、HTTP 安全响应头（CSP/HSTS/no-store）、1 MiB 请求体上限、有界未认证接口限流、备份校验路径隔离、Hub `config.json` 原子编译/`--check` 校验/替换/受控重启与失败自动回滚，以及中英双语无框架 SSR 控制台（`subgrid-server`）；以及 `subgrid-ctl doctor`、`enroll`、`sync`、`backup-verify` 与 `restore`。

## 信息架构图

```mermaid
flowchart TB
    subgraph ops ["操作员与浏览器"]
        browser["NOC 操作员浏览器<br/>无框架 SSR · 中英双语 · 明暗主题<br/>Argon2id + WebAuthn ES256 Passkey"]
    end

    subgraph cp ["控制平面（subgrid-server）"]
        tls["TLS 1.3 控制台与 API<br/>严格 CSP / HSTS / CSRF / RBAC<br/>有界限流器 · 1 MiB 请求体上限"]
        review["两阶段审查与 Step-up 复验<br/>审计日志 · 会话版本失效保护"]
        ipam["subgrid-core 配置编译器<br/>RFC 1918 IPAM · 局域网组<br/>Ed25519 签名 · EpochGuard 栅栏"]
        store[("SQLite STRICT v6<br/>ChaCha20-Poly1305 PSK 密文库<br/>哈希凭证与遥测历史")]
        bkp["经校验在线备份<br/>Ed25519 签名清单<br/>目录受限校验与灾备恢复"]
        mtls["TLS 1.3 mTLS 集群监听<br/>固定客户端证书 SHA-256 指纹"]
    end

    subgraph local_dp ["同机本地数据平面"]
        reloader["原子配置切换流程<br/>0600 临时文件 -> --check -> 原子替换 -> 失败回滚"]
        subnetrad["subnetrad（Zig <=512 KB）<br/>0600 Unix Domain Socket<br/>SOCK_DGRAM · status --json"]
    end

    subgraph diag ["隔离诊断体系"]
        passive["被动探活状态机<br/>丢包计数器增量根因分类器"]
        probe["subgrid-probe（独立隔离探针）<br/>只读 TCP / ICMP / PMTU 探测"]
    end

    subgraph spokes ["Spoke 节点接入与同步"]
        ctl["subgrid-ctl 客户端 CLI<br/>RFC 8628 Device Flow · Pre-Auth 令牌<br/>Ed25519 强验签增量同步"]
        bundles["一次性离线配置包<br/>MikroTik RouterOS .rsc · Spoke JSON"]
    end

    subgraph cluster ["远端 Hub 集群（HA Pattern A / B）"]
        agent["subgrid-hub-agent 同步代理<br/>TLS 1.3 mTLS · Ed25519 验签<br/>EpochGuard · 控制面失联保活"]
        remote_hub["远端 subnetrad Hub<br/>0600 config.json + 本地 受控重启"]
    end

    browser -->|"HTTPS TLS 1.3"| tls
    tls --> review --> ipam
    ipam <--> store
    store --> bkp
    ipam --> reloader -->|"--check 与原子替换"| subnetrad
    subnetrad -->|"UDS status --json"| passive --> store
    tls -->|"受限隔离执行"| probe -->|"JSON 报告"| store
    ctl <-->|"Device Flow / Pre-Auth / 签名同步"| tls
    tls -->|"单次下载 · 重放 410"| bundles
    mtls <-->|"TLS 1.3 mTLS + 签名同步信封"| agent
    store <--> mtls
    agent -->|"--check + 受控重启"| remote_hub
```

## 核心能力

**Subnetra v0.11.3 配置生效方式**　服务端设置 `default_hub.supervisor`，远程代理指定 `--supervisor`。该程序接收 `restart` 或 `stop` 参数。切换会短暂中断转发，Subgrid 在新建的 0600 数据报套接字上核对完整节点列表后才记录成功。未配置该程序时，服务端仍可监控已有 Hub。详见[部署与验收说明](docs/operations.md#subnetra-v1-activation)。

- **默认同机 Hub**：`subgrid-server` 通过本地 `0600` Unix Domain Socket 监管同机 `subnetrad`（`status --json`），配置变更经 `--check` 预检、原子替换、受控重启与失败自动回滚。
- **远端 Hub 集群与高可用**：支持分域多 Hub（如 `hub-default`、`hub-ap-*`）以及主备高可用组（Pattern A 共享 VIP + 单调 `EpochGuard` 栅栏，Pattern B 独立双 Hub 灾备）；`subgrid-hub-agent` 通过固定指纹 TLS 1.3 mTLS 同步，控制面失联时保持数据面转发不中断。
- **三类节点模型**：支持随时修改名称与类型（`general_host` 通用主机、`network_device` 网络设备、`edge_node` 边缘节点），不影响既有 IP 分配与链路 PSK。
- **零粘贴客户端授权**：基于 RFC 8628 Device Flow（`subgrid-ctl enroll`）自动下发完整服务端分配配置；同时支持受限 Pre-Auth Token、RouterOS/OpenWrt 一次性离线配置包及 Ed25519 签名的 `subgrid-ctl sync` 增量同步。
- **分级操作员、Passkey 与安全加固**：`Viewer` / `Operator` / `Admin` 三级角色 + 能力位掩码，支持 Argon2id + WebAuthn ES256 Passkey 登录、会话版本失效、高危变更两阶段审查与 Passkey Step-up 复验、严格 CSP/HSTS/no-store 响应头、有界未认证接口限流与完整审计日志。
- **被动与主动诊断**：带滞回防抖的被动探活状态机、基于丢包增量的根因分类器（准确区分单向 NAT 丢失与真实不可达），以及独立隔离的 `subgrid-probe` TCP/ICMP/PMTU 探针。
- **经校验在线备份与灾备恢复**：SQLite 在线一致性快照配合 Ed25519 签名清单、目录受限校验接口，以及带预恢复快照自动保护的 `subgrid-ctl backup-verify` / `restore`；无人值守定时备份通过 `subgrid-server --backup-once [--retain N]`（默认保留 14 份）完成，并已接入加固的 `subgrid-backup.timer`。

## 本地验证

提交前请先[启用公开仓库脱敏检查](CONTRIBUTING.md#public-repository-checks)，并人工核对暂存区内容。

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
./target/release/subgrid-server --self-check
./target/release/subgrid-ctl doctor
./target/release/subgrid-probe --help
./target/release/subgrid-hub-agent --self-check
```

初始化管理员并启动本地回环控制台：

```sh
SUBGRID_BOOTSTRAP_PASSWORD='change-me-strong-pass' \
  cargo run --bin subgrid-server -- --config subgrid.example.toml \
  --bootstrap-admin --username admin --display-name "Primary Admin"

cargo run --bin subgrid-server -- --config subgrid.example.toml
# 浏览器打开 http://127.0.0.1:8443/console/login（生产环境配置 tls_cert/tls_key 启用纯 TLS 1.3）
```

### 一条命令启动本地开发 / 演示（macOS 与 Linux）

```sh
scripts/dev-local.sh            # 编译、初始化管理员、启动模拟 subnetrad 与服务端
scripts/dev-local.sh --reset    # 先清空 .dev-local/ 工作目录
```

脚本会在已被 gitignore 忽略的 `.dev-local/` 目录里生成权限为 `0600` 的主密钥与签名密钥，
写出本地 `dev.toml`，初始化 `admin`（默认密码 `subgrid-dev-password`，可用 `SUBGRID_DEV_PASSWORD`
覆盖；端口可用 `SUBGRID_DEV_PORT` 覆盖），把 `scripts/sim-subnetrad.py` 当作 `subnetrad` 替身启动
（提供 `--check` 校验，以及应答 `status --json` 数据报的 `0600` UDS，
并持续变化对等体遥测数据），然后在 <http://127.0.0.1:8443/console> 提供控制台。按 Ctrl-C 停止，
模拟进程会自动清理。

### 后台任务、审计浏览与指标（v0.2）

- `server.diagnostics_poll_interval_secs`（默认 `30`，`0` 关闭）：定时采样 Hub UDS 做被动诊断，
  socket 不存在或离线时静默容忍。
- `server.hygiene_sweep_interval_secs`（默认 `300`，`0` 关闭）：清理过期/已吊销会话、过期/已消费的
  challenge 与复核单，把超时的 Device Flow 请求置为过期并释放预留的 `/32`，删除过期/已消费的离线包，
  并清理早于 `server.diagnostics_retention_days`（默认 `30`，`0` 表示全部保留；每个对等体最新一条快照始终保留）的诊断历史。
- 收到 `SIGINT` / `SIGTERM` 后优雅停机：停止后台任务、在限定时间内排空监听连接，退出前对 SQLite 执行
  `PRAGMA wal_checkpoint(TRUNCATE)`。
- `/console/audit` 是可筛选、可分页的中英双语审计浏览器；`GET /api/v1/audit` 支持 `action_prefix`、
  `actor`、`target_type`、`since`、`until`、`limit`（最大 500）、`offset` 与 `format=json|csv`
  （CSV 下载会对电子表格公式注入做中和）。
- `GET /metrics` 输出 Prometheus 文本指标：对回环客户端，或已登录且具备诊断权限的操作员（含管理员）开放；
  若配置了可选的 `server.metrics_bearer_token_path`，携带匹配的 `Authorization: Bearer <token>` 的请求也可访问
  （令牌文件须为 `0400`/`0600`，至少 16 个字符）。其余一律返回 `403`。
- 运行中的服务会对 `<database>.lock` 持有独占建议锁；只要该锁被持有，`--rotate-master-key`（含 `--dry-run`）
  和第二个服务实例都会被拒绝启动/执行。
- 启动时会把当前签名密钥 `key_id` 与上次记录的值比较，发生变化时写入 `key.signing.rollover_detected` 审计事件。
  管理员可通过 `GET /api/v1/keys/status` 或 `/console/operators` 页面底部的**密钥状态**面板查看当前/上一签名
  `key_id`、重叠期状态以及各节点 `psk_version` 分布。
- OpenWrt 与 Linux systemd 一次性离线包脚本支持通过环境变量 `SUBNETRAD_BIN` 与 `TUN_DEV` 覆盖默认路径/设备名。
  CI（`.github/workflows/ci.yml`）在 Ubuntu 与 macOS 上运行 fmt、clippy（`-D warnings`）与测试。
- **实时 SVG 拓扑：** `/console/diagnostics`（顶部）与 `/console/topology` 以纯服务端渲染的内联 SVG
  展示本地 Hub、已注册的远程 Hub 与受管节点，连线颜色表示实时在线状态，并附中英双语图例。
  `GET /api/v1/topology` 以 JSON 返回同一拓扑图，供外部工具使用。
- **Webhook 告警：** 配置 `server.alert_webhook_url`（可选 `alert_webhook_secret_path` 启用 HMAC-SHA256
  签名，以及 `alert_cooldown_secs` 冷却时间）后，对等体在线状态变化与 Hub 重载回滚时会推送告警；
  可通过 `POST /api/v1/alerts/test` 或 `/console/diagnostics` 上的**发送测试告警**按钮验证投递。详见运维手册。

## 生产部署与文档索引

- [运维部署与灾备恢复手册](docs/operations.md)
- [加固版 systemd 服务模板](deploy/systemd/)（`subgrid-server.service`、`subgrid-hub-agent.service`、`subgrid-backup.service`、`subgrid-backup.timer`）
- [系统架构（英文权威版）](docs/architecture.md)
- [路线图与五维验收矩阵](docs/roadmap.md)
- [参与贡献](CONTRIBUTING.md)
- [安全报告](SECURITY.md)
- [开发规范](AGENTS.md)

## 许可证

开源许可可选 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)。
