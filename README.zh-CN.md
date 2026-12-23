# Subgrid

[English](README.md)

**为 [Subnetra](https://github.com/jamiesun/subnetra) 覆盖网络设计的自托管控制平面与 NOC 管理控制台。**

Subgrid 采用 **Rust + 零框架服务端渲染（SSR）控制台**（无 React/Vue、无 npm 构建链），沿用 [Radix](https://github.com/talkincode/radix) 的布局骨架、双主题、双语与 Passkey 安全范式。它统一纳管本机默认 Hub、远程 Hub 集群与三类 Spoke 节点（通用主机 / 网络设备 / 边缘节点），同时严守 `subnetrad` ≤512 KB 纯 Zig 数据平面红线。

> **早期里程碑（M0 初始化阶段）。** 当前版本包含 Workspace 骨架、RFC 1918 权威 IPAM 与 Subnetra 配置编译器（`subgrid-core`）、SQLite `STRICT` 表结构与分级权限模型（`subgrid-store`）、本地 UDS 协议客户端与无框架总览仪表盘预览（`subgrid-server`），以及客户端 CLI 骨架（`subgrid-ctl`）。请勿直接将本初始化版本暴露在公网生产环境。

## 核心能力规划

- **默认同机 Hub**：`subgrid-server` 通过本地 `0600` Unix Domain Socket 监管同机 `subnetrad`（`status --json`、`policy add`、`save`），配置变更经 `--check` 预检、原子替换与失败自动回滚。
- **Hub 集群管理**：支持分域多 Hub（如 `hub-default`、`hub-ap-*`）以及主备高可用组（Pattern A 共享 VIP + NTP/Epoch 护栏，Pattern B 独立双 Hub 灾备）。
- **三类节点模型**：支持随时修改名称与类型（`general_host` 通用主机、`network_device` 网络设备、`edge_node` 边缘节点），不影响既有 IP 分配与链路 PSK。
- **零粘贴客户端授权**：基于 RFC 8628 Device Flow（`subgrid-ctl login`）自动下发完整服务端分配配置；同时支持受限 Pre-Auth Token（`subgrid-ctl join`）、RouterOS/OpenWrt 离线配置包及 Ed25519 签名的 `subgrid-ctl sync` 增量同步。
- **分级操作员与 Passkey**：`Viewer` / `Operator` / `Admin` 三级角色 + 能力位掩码，支持 WebAuthn Passkey 登录与高危变更两阶段审查确认。
- **无框架 NOC 控制台**：静态资源编译期内嵌，支持浅色/深色/跟随系统与中英文切换，提供五区总览仪表盘与静默丢包风向标。

## 本地验证（M0）

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --bin subgrid-server -- --self-check
cargo run --bin subgrid-ctl -- doctor
```

本地回环预览无框架 NOC 控制台：

```sh
cargo run --bin subgrid-server -- --config subgrid.example.toml
# 浏览器打开 http://127.0.0.1:8443/console/
```

## 文档索引

- [系统架构（英文权威版）](docs/architecture.md)
- [路线图与五维验收矩阵](docs/roadmap.md)
- [参与贡献](CONTRIBUTING.md)
- [安全报告](SECURITY.md)
- [开发规范](AGENTS.md)

## 许可证

开源许可可选 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE)。
