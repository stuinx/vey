# vey

vey 是面向 Debian 和 Alpine 的网络网关控制面。CLI、终端菜单、Web UI 和规则编译器共用一套配置与应用流程，状态保存在 `/etc/vey/state.json`（Schema v2）。

## 部署角色

| 角色 | 用途 |
| --- | --- |
| `server` | 提供 VLESS 代理入口，可选 DoH 和递归 DNS。 |
| `client` | 为局域网提供透明代理、DNS 分流和节点切换。 |
| `landing` | 提供 VLESS 落地入口，支持 XHTTP 和可选 TCP/TLS。 |
| `relay` | 通过 nftables 或 Xray 中转端口，可配置反向代理。 |

## 快速安装

在 Debian 或 Alpine（amd64 / arm64）上，从项目目录运行：

```sh
sudo sh ./install.sh
vey version
vey install client --help
```

安装脚本从 `stuinx/vey` Releases 下载并校验 Linux 二进制，默认安装到 `/usr/local/bin/vey`。离线安装时用 `VEY_OFFLINE_DIR` 指定二进制及其 `.sha256` 文件所在目录。按目标选择一条角色初始化命令；应用配置前需准备该角色所需的系统组件及证书。

```sh
sudo vey install server --domain server.example.com --cert fullchain.pem --key privkey.pem
sudo vey install client --lan-interface eth0 --lan-cidr 192.168.1.0/24
sudo vey install landing --domain landing.example.com --cert fullchain.pem --key privkey.pem
sudo vey install relay --engine auto
```

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `vey help` / `vey menu` | 查看完整命令或打开终端仪表盘。 |
| `vey status --json` / `vey apply` | 查看部署状态或重新应用配置。 |
| `vey node list` / `vey node use <tag>` | 查看和切换代理节点。 |
| `vey rules update` / `vey update` | 更新规则或 vey 二进制。 |
| `vey ui enable` / `vey ui status` | 启用 Web UI 或查看其状态。 |

## Web UI 与架构

内置 de_GWD 风格的五页 Web UI：概览、中转、DDNS & WireGuard、节点管理、系统更新。可用 `vey ui serve --demo --listen 127.0.0.1:8080` 在本机预览。

控制面只依赖 Go 标准库，使用 `CGO_ENABLED=0 go build -o vey ./cmd/vey` 即可构建单一二进制。HTML、CSS 和 JavaScript 随二进制嵌入。实际部署按角色使用 Xray、mosdns、nftables 等系统组件。详见 [架构规格书](docs/DESIGN.md)。
