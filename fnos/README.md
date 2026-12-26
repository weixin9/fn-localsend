# LocalSend 飞牛 fnOS 应用 (`localsend-fnos`)

本目录将 LocalSend 核心 Rust 协议栈（`packages/core`）封装为符合飞牛 **fnOS** 应用开放平台规范的原生 `.fpk` 应用，接入**飞牛统一网关（Unified Gateway）**。

## 架构说明

```text
飞牛桌面 (iframe: /app/localsend)
   │  经飞牛统一网关校验 NAS 登录态后转发至 ${TRIM_APPDEST}/app.sock
   ▼
localsend-fnos (单静态 Rust 守护进程)
   ├── 管理面 (Management Plane)
   │     ├── 默认监听飞牛统一网关 Unix Domain Socket (${TRIM_APPDEST}/app.sock)
   │     ├── 可选开启独立 HTTP 管理端口 (双端口分离扩展，支持在线热启停)
   │     └── 内嵌零外部依赖 Web UI + REST API + WebSocket 实时状态流
   │
   └── 协议面 (Protocol Plane)
         ├── LocalSend v2 HTTPS/mTLS 服务端与客户端 (默认 TCP 53317)
         ├── IPv4 (224.0.0.167) + IPv6 (ff12::fd3a:e420) UDP 组播发现 (UDP 53317)
         └── 自动对接飞牛 data-share 共享目录 (LocalSend) 与授权存储空间目录
```

## 目录结构

| 路径 | 说明 |
| :--- | :--- |
| `fnos/src/` | Rust 守护进程源码（协议调度、持久化存储、飞牛统一网关 `axum` 服务） |
| `fnos/web/index.html` | 内嵌轻量级 Web 管理界面（支持接收审批、实时进度、NAS 目录浏览发送文件/文件夹/文本消息、热重载配置） |
| `fnos/fpk/` | 飞牛 `.fpk` 标准打包骨架（`manifest`、`app/ui/config`、`config/privilege`、`config/resource`、`wizard/*`、`cmd/*`、图标） |
| `fnos/scripts/build_fpk.sh` | 调用官方 `fnpack` 构建 `x86` / `arm` 架构 `.fpk` 安装包的自动化脚本 |
| `.github/workflows/build_fnos_fpk.yml` | GitHub Actions 双架构（`x86_64` + `aarch64` 静态 musl）自动编译与 `.fpk` 打包工作流 |

## 使用 GitHub Actions 自动打包

1. 将代码推送到你的 GitHub 仓库（推送到 `main` / `master` 分支，或在 GitHub 页面 **Actions → Build fnOS FPK (x86 & ARM) → Run workflow** 手动触发）。
2. 构建完成后，在对应 Workflow Run 底部的 **Artifacts** 下载：
   - `LocalSend-<version>-fnos-x86.fpk`（适用于 x86_64 飞牛设备）
   - `LocalSend-<version>-fnos-arm.fpk`（适用于 ARM64 飞牛设备）
3. 若推送 `v*` 标签（如 `git tag v1.19.2 && git push origin v1.19.2`），工作流会自动创建 GitHub Release 并挂载双架构 `.fpk` 与 `.sha256` 校验文件。

### 可选：配置飞牛开发者签名证书（正式上架用）

- 默认未配置证书时，脚本自动附加 `--nosign` 生成本地/手动安装调试包。
- 若你已在飞牛开发者中心申请了开发者签名证书，可在 GitHub 仓库 **Settings → Secrets and variables → Actions** 中添加：
  - `FNPACK_PRIVATE_KEY`：`developer.key` 私钥全文
  - `FNPACK_CERTIFICATE`：`developer.crt` 证书全文
  配置后 GitHub Actions 会自动导入证书并产出正式签名 `.fpk` 包。

## 飞牛 NAS 安装与权限提示

1. 登录飞牛 fnOS 桌面 → 打开 **应用中心** → 右上角 **手动安装** → 上传对应架构的 `.fpk` 文件。
2. 安装后默认创建 **LocalSend** 共享文件夹作为接收目录，可在飞牛「文件管理」中直接查看接收的文件。
3. 如需从 NAS 发送其他个人目录或共享空间中的文件，请前往 **应用中心 → LocalSend → 设置** 为应用勾选授予对应文件夹的读写/只读权限。
4. 如启用了飞牛系统防火墙，请放行局域网 **TCP/UDP `53317`** 端口（管理界面走飞牛统一网关，无需额外放行管理端口）。
