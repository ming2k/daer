# daer

daer 是用于 Linux 主机和网关的 eBPF 透明代理。它按规则分流，无需逐个配置应用的代理设置。灵感来自 [dae](https://github.com/daeuniverse/dae)。

[English](README.md)

## 安装

支持 x86_64 和 ARM64，需要 Linux 6.6+、glibc 2.35+ 和 systemd。

```bash
curl -fsSL https://raw.githubusercontent.com/ming2k/daer/main/scripts/install.sh | bash
```

脚本会校验并安装最新的 [GitHub 正式版](https://github.com/ming2k/daer/releases)，升级时保留现有配置。

## 启动

先完成[主机网络设置](docs/how-to/deployment.md#host-sysctls)，再编辑 `/etc/daer/config.toml`。可以参考 `/etc/daer/example.toml` 和[配置指南](docs/how-to/configuration/index.md)。

```bash
sudo daer check -c /etc/daer/config.toml --host
sudo systemctl enable --now daer
```

升级后运行 `sudo systemctl restart daer`。

[部署与排障](docs/how-to/deployment.md) · [命令参考](docs/reference/cli.md) · [从源码构建](docs/dev/build-and-run.md) · [AGPL-3.0](LICENSE)
