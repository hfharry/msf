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

## 运行与排障

```sh
sudo systemctl status msf
sudo systemctl stop msf
sudo msf status
sudo msf stop --timeout 20s --force
sudo msf restart
msf logs msf
msf logs --lines 200 mosdns
msf logs --lines 200 mihomo
sudo msf doctor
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
