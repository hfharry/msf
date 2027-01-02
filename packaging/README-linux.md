# msf Linux 安装包（amd64 / arm64 + systemd）

这个压缩包包含 `msf` Linux 静态二进制（内置 WebUI）、`systemd` 单元模板、安装脚本与卸载脚本。请下载与主机 CPU 架构匹配的压缩包：`msf-linux-amd64.tar.gz` 或 `msf-linux-arm64.tar.gz`。

## 安装

```sh
tar -xzf msf-linux-<arch>.tar.gz
cd msf-*-linux-<arch>
sha256sum -c SHA256SUMS
sudo ./install.sh
```

默认路径：

- 二进制：`/usr/local/bin/msf`
- 数据目录：`/opt/msf`
- WebUI：`http://<server-ip>:7777`
- systemd 服务：`msf`

自定义安装：

```sh
sudo ./install.sh --data-dir /opt/msf --host 0.0.0.0 --port 7777
```

## 双核心（Mihomo / Sing-Box reF1nd）

MSF 支持 `Mihomo` 与 `Sing-Box (reF1nd)` 双代理核心共存与无感热切换：

- **安装、libc 适配与预装**：初始化向导支持直接选择初始核心，默认预装双核心（`preinstall_dual_core: true`），二进制校验直连 GitHub Release API `assets[].digest`。Linux 端自动识别宿主机动态加载器（`glibc` 优先 `*-purego.tar.gz`，Alpine/`musl` 或极简静态根文件系统自动优选 `*-musl.tar.gz`），并在落盘前通过 ELF `PT_INTERP` 校验与暂存二进制版本探活拦截不兼容二进制。
- **严格路由等价与热切换**：在 WebUI「代理核心」卡片或 CLI 执行 `sudo msf switch-core <mihomo|singbox>`。当 MSF 守护进程在线时，CLI 通过本地 Unix Domain Socket（`data/msf-control.sock`）委派给常驻 `ServiceManager` 执行，确保新核心子进程始终受看门狗托管（如进程在线但控制套接字不可达则安全拒绝）。切换前默认严格校验转发等价性（显式保留末尾 `MATCH,REJECT`/`REJECT-DROP`、`clash_mode` `direct`/`global` 规则与已验证本地规则集缓存，存在失效目标、缺失必需规则集或不可解析规则时直接拒绝并保持原核心 0ms 无中断运行）；落库事务失败自动补偿回滚至原核心。
- **自定义 Sing-Box JSON**：自定义配置存放于 `configs/singbox/user_configs/*.json`。MSF 在隔离暂存文件先执行 `sing-box check` 校验再切换，提供原子 `save-and-apply` 与历史回滚校验，校验或重启失败时保持原运行副本与最近可用快照不变，不改写用户源文件以外的运行时契约（仅在 `configs/singbox/config.runtime.json` 归一化监听、`default_mark: 255` 与 `clash_api`）。
- **备份恢复与安全升级**：`format_version: 2` 全量备份自动排除 `cache.db`/`*.db-wal`/`*.db-shm`/`*.dump`/`config.runtime.*`/`configs/mihomo/ui/**`，导出前执行同口径限额与回环 SQLite `PRAGMA quick_check`；恢复采用净空组装与启动崩溃日志自愈。`install.sh` 在服务运行时拒绝 `--no-start` 并校验 `systemctl stop` 真正退出（`MainPID == 0`）后才执行实库迁移与二进制替换。

## 运行与排障

```sh
sudo systemctl status msf
sudo systemctl stop msf
sudo msf status
sudo msf switch-core singbox
sudo msf switch-core mihomo
sudo msf stop --timeout 20s --force
sudo msf restart
msf logs msf
msf logs --lines 200 mosdns
msf logs --lines 200 mihomo
msf logs --lines 200 singbox
msf logs --lines 200 proxy
sudo msf doctor --json
sudo msf network-cleanup
```

`msf.service` 在 `ExecStopPost` 中自动调用 `msf network-cleanup`（并带精确 7 字段 `pref` 兜底），仅清理 MSF 托管的 `inet msf` 表和 table 100 策略路由，不会误删第三方策略路由。

## 升级

使用内置更新命令（自动校验压缩包 SHA-256，也可通过 `--sha256` 显式指定校验和）：

```sh
sudo msf update
```

或下载新版本压缩包后重新运行 `sudo ./install.sh`（自动执行数据库迁移、探活验证并在启动失败时自动回滚至旧二进制与旧 unit 文件）。

## 卸载

```sh
sudo msf uninstall
# 或使用安装包内脚本：
sudo ./uninstall.sh
```

非交互环境默认保留 `/opt/msf` 数据目录；如需彻底清除数据目录：

```sh
sudo msf uninstall --purge --yes
sudo ./uninstall.sh --purge --yes
```
