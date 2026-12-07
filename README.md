# daer

daer is an eBPF transparent proxy for Linux hosts and gateways. It routes traffic by rule without per-app proxy settings. Inspired by [dae](https://github.com/daeuniverse/dae).

[简体中文](README.zh-CN.md)

## Install

Requires Linux 6.6+, glibc 2.35+, and systemd on x86_64 or ARM64.

```bash
curl -fsSL https://raw.githubusercontent.com/ming2k/daer/main/scripts/install.sh | bash
```

The script installs the latest [GitHub release](https://github.com/ming2k/daer/releases), verifies its checksum, and preserves your configuration on upgrades.

## Start

Apply the [host network settings](docs/how-to/deployment.md#host-sysctls) and edit `/etc/daer/config.toml`. Start from `/etc/daer/example.toml` or follow the [configuration guide](docs/how-to/configuration/index.md).

```bash
sudo daer check -c /etc/daer/config.toml --host
sudo systemctl enable --now daer
```

After an upgrade, run `sudo systemctl restart daer`.

[Deployment and troubleshooting](docs/how-to/deployment.md) · [CLI reference](docs/reference/cli.md) · [Build from source](docs/dev/build-and-run.md) · [AGPL-3.0](LICENSE)
