# xfr Role

Deploys [xfr](https://github.com/lance0/xfr) server as a systemd service for network performance testing. xfr is a modern iperf3 alternative with multi-client server support, QUIC, and UDP modes.

Variables: `defaults/main.yml`.

## Usage

Test from a client:

```bash
# TCP test (client -> server)
xfr snappy.sfmix.org -p 5202

# Reverse / download test
xfr snappy.sfmix.org -p 5202 -R

# Parallel streams (4x)
xfr snappy.sfmix.org -p 5202 -P 4

# UDP test
xfr snappy.sfmix.org -p 5202 -u -b 1G

# QUIC test
xfr snappy.sfmix.org -p 5202 --quic
```
