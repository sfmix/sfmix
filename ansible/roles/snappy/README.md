# Snappy Speed Test Server Role

Ansible role providing common infrastructure for the snappy.sfmix.org speed test server. This role orchestrates network tuning, nginx reverse proxy, and multiple speed test implementations.

Imported speed-test roles and their tags: `tasks/main.yml`. Sysctl and txqueuelen settings: `tasks/network_tuning.yml`. Variables: `defaults/main.yml`.

## Network Performance Optimizations

### Interface Tuning
- **TX Queue Length**: 10,000 (increased from 1,000)
- Prevents packet drops during traffic bursts on the virtio interface

### Performance Results
With these optimizations, snappy achieves:
- **Single stream**: ~730 Mbps (73% of 1 Gbps client link)
- **4 parallel streams**: ~840 Mbps (84% of 1 Gbps client link)
- **Improvement**: +75% over baseline configuration

**Note**: Web-based speed tests (JavaScript/HTTP) typically achieve 70-90% of iperf3 performance due to browser overhead. For maximum accuracy, use iperf3 directly.

## Requirements

- Debian/Ubuntu target host
- Kernel with BBR support (4.9+)
- Docker installed on target host
- Ansible collections:
  - `community.general`
  - `ansible.posix`
  - `community.docker`

## Network Tuning Technical Details

### Why BBR?
BBR (developed by Google) measures the actual delivery rate and RTT of the connection to find the optimal sending rate, rather than relying on packet loss as a congestion signal. This results in:
- Higher throughput on lossy networks
- Lower latency
- Better fairness between flows

## Testing Performance

```bash
# Single stream download test (server -> client)
iperf3 -c snappy.sfmix.org -R -t 30

# Parallel streams (4x)
iperf3 -c snappy.sfmix.org -R -P 4 -t 30

# Upload test (client -> server)
iperf3 -c snappy.sfmix.org -t 30
```

## Troubleshooting

Check applied settings:
```bash
# Verify BBR is active
cat /proc/sys/net/ipv4/tcp_congestion_control

# Check buffer sizes
sysctl net.core.rmem_max net.core.wmem_max

# Verify TX queue length
ip link show ens18 | grep qlen
```

## References

- [BBR Congestion Control](https://queue.acm.org/detail.cfm?id=3022184)
- [Linux TCP Tuning](https://www.kernel.org/doc/Documentation/networking/ip-sysctl.txt)
- [iperf3 Documentation](https://iperf.fr/)
