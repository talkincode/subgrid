# Subgrid

[English](README.md) · [本地演示](#本地演示) · [部署](#部署) · [运维手册](docs/operations.md)

**Subgrid 是 [Subnetra](https://github.com/jamiesun/subnetra) 的自托管控制平面和网络运维控制台。** 你可以在同一个控制台接入设备、分配私网地址、审查路由变更，查看本地和远程 Hub 上有哪些节点在线。

Subgrid 的 Rust 服务端管理配置、采集状态，Subnetra 的 Zig 守护进程 `subnetrad` 独立转发数据包。控制平面暂时离线时，Hub 仍可按现有配置转发。

![NOC 控制台和 subgrid-ctl 连接 subgrid-server。服务端通过配置文件和 Unix 套接字管理本地 Hub，通过双向 TLS 连接 subgrid-hub-agent 管理远程 Hub。](docs/images/subgrid-architecture.zh-CN.webp)

## 本地演示

在 macOS 或 Linux 上安装 Python 3 和带 Cargo 的 [Rust 1.91.0](rust-toolchain.toml)，然后在仓库根目录运行以下命令。脚本会编译 Subgrid 并启动模拟 Hub，控制台只监听本机回环地址，无需创建 VPN 接口或另行安装 Subnetra。

```sh
./scripts/dev-local.sh
```

1. 打开[本地控制台](http://127.0.0.1:8443/console/login)，使用账号 `admin` 和**仅供演示的密码** `subgrid-dev-password` 登录。在 **Preferences** 中选择**简体中文**。
2. 进入**节点与局域网组 → 新增节点**，节点名称填 `demo-host`，显示名填 `Demo host`。保留默认类型“普通主机”，导出网段留空，点击**创建节点**。
3. 进入 **Hub 管理**，点击**审查配置变更**，确认变更。
4. 演示环境每 10 秒采样一次。等到下一次采样后，打开或刷新**链路诊断**，即可找到 `demo-host`。节点状态由模拟器提供，演示过程不产生真实隧道流量。

工作台汇总节点状态、过期采样、待审批设备和待应用变更。点击状态数字可筛选节点，点击拓扑卡片可查看链路详情。系统菜单按权限展示备份、审计和操作员设置。审查时会比较磁盘配置与受管配置，重启前请核对移除项中是否含未受管链路。重启会短暂中断转发。版本、文件或待应用内容发生变化时须重新审查。若执行结果不明确，请刷新快照记录核实后再重试。

按 **Ctrl+C** 停止演示。数据库、密钥和配置会保留在 `.dev-local/`。可用 `SUBGRID_DEV_PORT` 更换端口，或在首次启动前用 `SUBGRID_DEV_PASSWORD` 设置密码。**执行 `./scripts/dev-local.sh --reset` 会清空全部演示数据**，然后重新启动。

## 接入设备

点击顶部“添加”打开接入中心。接入主机或路由器时选“添加网络节点”，使用应用服务时选“添加应用设备”，用手机监控网络时选“接入移动管理端”。可用入口取决于操作权限和已登记的应用。拒绝配对只需输入配对码并核对指纹，批准配对才需要填写名称。

在**应用管理 → 服务节点**中，管理员可通过“管理名称”为网关设置仅在控制台显示的名称，方便核对应用里的实验室编号。切换前，确认页会说明该应用是否按设备保留内网访问授权。

对于已配置独立 Linux 隧道的网关，管理员可在**应用管理 → 服务节点 → 网关限速**中分别设置下载和上传上限，查看生效状态。所有设备共享限速，填 0 可解除对应方向的限制。参见[部署说明](docs/gateway-bandwidth.md)。

| 使用场景 | 接入方式 |
| --- | --- |
| 可交互的主机 | 在主机上运行 `subgrid-ctl enroll --server URL --name NAME`，在控制台的**接入中心**中批准短码，客户端即可收到签名配置。 |
| 应用程序 | 离线安装时在**新增节点**中选择“应用节点”，也可以通过命令行接入，运行 `subgrid-ctl enroll --server URL --name NAME --node-type application`。无人值守接入时，令牌的节点类型也要选择 `application`。默认 MTU 为 1436，应用节点不能导出局域网网段。 |
| 无人值守部署 | 签发预授权令牌，限定节点类型、有效期和使用次数。运行 `subgrid-ctl enroll` 时通过 `--token` 传入。 |
| 路由器或离线安装 | 通过一次性下载链接获取 Subnetra JSON 配置、RouterOS `.rsc`、OpenWrt 脚本或 Linux systemd 脚本。 |
| 应用配对 | 登记[本地应用服务](docs/service-enrollment.md)后，在**应用管理**中核对节点配对码和指纹，设置默认节点，签发一次性设备二维码，切换节点或吊销授权。 |
| Android 手机 | 使用 [SubLink](SubLink/README.md) 导入加密二维码或文件，还可按需开启移动端诊断。 |

Subgrid 为每个 Spoke 分配一个 RFC 1918 私网 `/32` 地址和独立的链路密钥。修改节点名称或类型时，两者都保留。已接入的客户端运行 `subgrid-ctl sync` 时，会先验证 Ed25519 签名，再替换本地配置。

## 日常运维

可按名称、地址或 ID 搜索网络节点。类型、状态和排序保存在页面地址中，刷新后仍然有效。打开“详情”可查看配置和密钥版本、获取配置包，有诊断权限时还可查看最近的采样。选择部署平台后会突出显示推荐的配置包。创建节点后仍需部署，详情窗口打开时会在一分钟内自动检查采样。手机端可直接在卡片中操作。应用设备已获授权并不代表设备在线。

| 任务 | 操作入口 |
| --- | --- |
| 管理路由 | 在**节点与局域网组**中设置导出网段和局域网互通组。在 **Hub 管理** 中审查编译结果，查看配置生效与回滚记录。 |
| 排查链路 | 从**网络拓扑**定位节点，再到**链路诊断**查看在线状态和丢包计数。可用独立的 `subgrid-probe` 进程探测 ICMP、TCP 或路径 MTU。外部工具可通过 `GET /api/v1/topology` 读取拓扑。 |
| 监控变更 | 采集 [Prometheus 指标](docs/operations.md#14-prometheus-metrics-access--optional-static-bearer-token)，为在线状态变化和配置回滚设置 [Webhook 告警](docs/operations.md#15-live-svg-topology--webhook-alerting)。支持筛选审计日志，或通过 `GET /api/v1/audit` 导出 JSON 或 CSV。 |
| 管理权限 | 在 viewer、operator、admin 三级角色基础上分配具体权限。高风险变更需要审查确认，启用通行密钥后还需再次验证。管理员可以撤销会话、查看密钥状态。 |
| 管理远程 Hub | 在**集群与备份**中注册远程代理并固定客户端证书指纹。代理使用 TLS 1.3 双向认证，验证更新签名，并拒绝 epoch 值落后的配置更新。 |
| 备份与恢复 | 为 SQLite 创建在线备份和签名清单，也可用 [systemd 定时器](deploy/systemd/subgrid-backup.timer)安排自动备份。按[灾备恢复步骤](docs/operations.md#disaster-recovery-restore)使用 `subgrid-ctl backup-verify` 验证备份，再用 `subgrid-ctl restore` 恢复。 |

[示例配置](subgrid.example.toml)每 30 秒采集一次 Hub 状态，每 5 分钟清理一次过期记录，诊断历史保留 30 天。即使历史记录过期，每个节点的最新样本也会保留。

## 管理访问与密钥退役

管理员可在「节点与局域网组」中签发管理访问白名单、轮换单条链路密钥或退役节点。签发后须在每个受保护的 Linux 分支安装签名策略，并为 Hub 配置启动钩子。换钥后需要用新的一次性配置包重新配置分支。备份目录使用 0700 权限，备份文件使用 0600 权限。详见[部署与恢复手册](docs/managed-security.md)和[本地验收记录](docs/managed-security-acceptance.md)。

可选的 [Linux 主机部署方案](docs/host-assurance.md) 让守护进程使用专用非 root 账号，核对时钟同步与权限，并通过 Prometheus 提供 Hub 健康指标。部署前请验证签名归档。实测数据和适用范围见 [128 节点主备恢复验收](docs/host-assurance-acceptance.md)。

在「安全态势」中可核对节点与局域网组是否已生效，查看策略偏差和近期变更。运维员需要同时具备审计和诊断权限。启用[策略监测和回执采集](docs/security-posture.md)后，可核验 Hub 现场检查结果和 Linux 分支的签名策略部署情况。仅签发策略无法确认现场是否已执行。

## 部署

在本机构建并检查 `target/release/` 下的四个程序。服务端已内嵌中英文控制台的 HTML、CSS 和 JavaScript，无需安装 Node.js。

```sh
cargo build --release --workspace --locked
./target/release/subgrid-server --self-check
./target/release/subgrid-ctl doctor
./target/release/subgrid-probe --help
./target/release/subgrid-hub-agent --self-check
```

1. 按[运维手册](docs/operations.md)修改 `subgrid.example.toml`，配置 TLS 1.3，检查实际部署配置并初始化首个管理员。SQLite 中的链路密钥已加密，请将外部主密钥和签名密钥与数据库分开备份。
2. 在服务端设置 `default_hub.supervisor`，在远程代理上指定 `--supervisor`。未配置服务管理程序时，服务端仍可监控已有 Hub，但无法应用变更。详见 [systemd 模板](deploy/systemd/)和[配置生效要求](docs/operations.md#subnetra-v1-activation)。
3. **请为短暂的转发中断预留维护窗口。** Subgrid 先运行 `subnetrad --check`，再原子替换配置并请求受控重启，最后通过权限为 `0600` 的本地 Unix 套接字核对实际节点列表。若替换后启动或核验失败，Subgrid 会尝试恢复上一份配置。请检查回滚结果并验证实际流量。

[Subnetra v0.11.3 验收记录](docs/subnetra-v1-acceptance.md)列出了 Linux 上的真实转发、回滚和远程 Hub 测试结果。测试范围未涵盖生产环境的 systemd 授权、128 个 Spoke 的负载或 RouterOS 实机。

## 参与开发

请先阅读[系统架构](docs/architecture.md)、[路线图与验收矩阵](docs/roadmap.md#acceptance-matrix)和[开发规范](AGENTS.md)。按[本地验证步骤](CONTRIBUTING.md#verify-locally)运行检查，提交前启用[公开仓库脱敏检查](CONTRIBUTING.md#public-repository-checks)。安全问题请[私下报告](SECURITY.md)。

## 许可证

可选择 [MIT](LICENSE-MIT) 或 [Apache-2.0](LICENSE-APACHE) 许可。
