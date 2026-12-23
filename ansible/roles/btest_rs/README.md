# btest-rs Role

Deploys [btest-rs](https://github.com/jof/btest-rs) server as a systemd service. btest-rs implements the MikroTik bandwidth-test protocol, supporting TCP and UDP modes with multi-connection support.

Variables: `defaults/main.yml`. Firewall ports: `roles/snappy/tasks/firewall.yml`.

## Usage

Test from a MikroTik device:

```
/tool bandwidth-test snappy.sfmix.org protocol=tcp direction=receive duration=10s
/tool bandwidth-test snappy.sfmix.org protocol=udp direction=receive duration=10s remote-udp-tx-size=1500
```
