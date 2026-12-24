# Subgrid

[English](README.md)

**为 [Subnetra](https://github.com/jamiesun/subnetra) 覆盖网络设计的自托管控制平面与 NOC 管理控制台。**

Subgrid 采用 **Rust + 零框架服务端渲染（SSR）控制台**（无 React/Vue、无 npm 构建链），沿用 [Radix](https://github.com/talkincode/radix) 的布局骨架、双主题、双语与 Passkey 安全范式。它统一纳管本机默认 Hub、远程 Hub 集群与三类 Spoke 节点（通用主机 / 网络设备 / 边缘节点），同时严守 `subnetrad` ≤512 KB 纯 Zig 数据平面红线。

> **当前里程碑（M0–M5 全量完成）。** 已落地：RFC 1918 权威 IPAM、Subnetra Hub/Spoke 配置编译器、MikroTik RouterOS `.rsc` 生成器、ChaCha20-Poly1305 链路 PSK 信封加密、Ed25519 同步/集群/备份签名验签、被动探活状态机与丢包增量根因分类器，以及 HA Pattern A/B `EpochGuard`（`subgrid-core`）；SQLite `STRICT` v6 表结构、分级 RBAC、Argon2id + WebAuthn ES256 Passkey、会话版本失效、两阶段审查确认、节点 CRUD（改名/改类型严格保留 IP 与加密 PSK）、`lan_groups`、重载与回滚快照、一次性离线配置包、RFC 8628 Device Flow 预留与释放、作用域 Pre-Auth Token、哈希化节点同步凭证、被动遥测快照、主动探测记录、远端 Hub 集群注册与单调 Epoch 栅栏、经校验的 SQLite 在线备份与灾备恢复，以及审计日志（`subgrid-store`）；独立隔离的只读主动 TCP/ICMP/PMTU 探针（`subgrid-probe`）；远端 Hub TLS 1.3 mTLS 同步代理（`subgrid-hub-agent`）；纯 TLS 1.3 控制台与集群 mTLS 监听、Hub `config.json` 原子编译/`--check` 校验/替换/UDS 热重载与失败自动回滚、全套接入/诊断/集群与备份 API，以及含 `/console/onboarding`、`/console/diagnostics` 与 `/console/cluster` 的中英双语无框架 SSR 控制台（`subgrid-server`）；以及 `subgrid-ctl doctor`、`enroll`、`sync`、`backup-verify` 与 `restore`。

## 核心能力规划

- **默认同机 Hub**：`subgrid-server` 通过本地 `0600` Unix Domain Socket 监管同机 `subnetrad`（`status --json`、`policy add`、`save`），配置变更经 `--check` 预检、原子替换与失败自动回滚。
- **Hub 集群管理**：支持分域多 Hub（如 `hub-default`、`hub-ap-*`）以及主备高可用组（Pattern A 共享 VIP + NTP/Epoch 护栏，Pattern B 独立双 Hub 灾备）。
- **三类节点模型**：支持随时修改名称与类型（`general_host` 通用主机、`network_device` 网络设备、`edge_node` 边缘节点），不影响既有 IP 分配与链路 PSK。
- **零粘贴客户端授权**：基于 RFC 8628 Device Flow（`subgrid-ctl login`）自动下发完整服务端分配配置；同时支持受限 Pre-Auth Token（`subgrid-ctl join`）、RouterOS/OpenWrt 离线配置包及 Ed25519 签名的 `subgrid-ctl sync` 增量同步。
- **分级操作员与 Passkey（M1 已落地）**：`Viewer` / `Operator` / `Admin` 三级角色 + 能力位掩码，支持 Argon2id + WebAuthn ES256 Passkey 登录、会话版本失效、高危变更两阶段审查与 Passkey Step-up 复验，以及完整审计日志。
- **无框架 NOC 控制台**：静态资源编译期内嵌，支持纯 TLS 1.3 监听、浅色/深色/跟随系统与中英文切换，提供总览、节点与局域网组、Hub 热重载与离线包、操作员/Passkey 管理与审计日志视图。

## 本地验证

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin subgrid-server -- --self-check
cargo run --bin subgrid-ctl -- doctor
cargo run --bin subgrid-probe -- --help
cargo run --bin subgrid-hub-agent -- --self-check
```

初始化管理员并启动本地回环控制台：

```sh
SUBGRID_BOOTSTRAP_PASSWORD='change-me-strong-pass' \
  cargo run --bin subgrid-server -- --config subgrid.example.toml \
  --bootstrap-admin --username admin --display-name "Primary Admin"

cargo run --bin subgrid-server -- --config subgrid.example.toml
# 浏览器打开 http://127.0.0.1:8443/console/login（生产环境配置 tls_cert/tls_key 启用纯 TLS 1.3）
```

## 文档索引

- [系统架构（英文权威版）](docs/architecture.md)
- [路线图与五维验收矩阵](docs/roadmap.md)
- [参与贡献](CONTRIBUTING.md)
- [安全报告](SECURITY.md)
- [开发规范](AGENTS.md)

## 许可证

开源许可可选 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)。
