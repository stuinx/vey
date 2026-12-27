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

在 Debian 或 Alpine（amd64 / arm64）上，任选一条命令安装：

```sh
curl -fsSL https://raw.githubusercontent.com/stuinx/vey/main/install.sh | sudo sh
curl -fsSL https://raw.githubusercontent.com/stuinx/vey/main/i | sudo sh
curl -fsSL https://raw.githubusercontent.com/stuinx/vey/main/i | sudo env VEY_MIRROR_PREFIX=https://mirror.example sh
curl -fsSL https://raw.githubusercontent.com/stuinx/vey/main/i | sudo env VEY_NO_MENU=1 sh
```

脚本校验 Releases 中的二进制并安装到 `/usr/local/bin/vey`，有控制终端时自动打开菜单。设置 `VEY_NO_MENU=1` 可跳过菜单。已检出项目时，也可运行 `sudo sh ./install.sh` 或 `sudo ./i`。

`VEY_MIRROR_PREFIX` 是发行文件的镜像前缀。通过脚本启动菜单时，该设置也供角色依赖引导使用。`VEY_OFFLINE_DIR` 用于指定 vey 二进制及其 `.sha256`、角色所需的 Xray 或 mosdns 发行文件目录。Xray 需配套 `.dgst`。缺少系统包时，角色引导仍使用系统包管理器。

也可以直接执行角色初始化命令。vey 会安装该角色缺少的运行组件。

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
| `sudo vey uninstall --keep-ssl` | 确认后移除部署并保留证书目录。自动化执行时加 `--yes`。 |

## Web UI 与架构

内置 de_GWD 风格的五页 Web UI：概览、中转、DDNS & WireGuard、节点管理、系统更新。可用 `vey ui serve --demo --listen 127.0.0.1:8080` 在本机预览。

控制面只依赖 Go 标准库，使用 `CGO_ENABLED=0 go build -o vey ./cmd/vey` 即可构建单一二进制。HTML、CSS 和 JavaScript 随二进制嵌入。实际部署按角色使用 Xray、mosdns、nftables 等系统组件。详见 [架构规格书](docs/DESIGN.md)。
