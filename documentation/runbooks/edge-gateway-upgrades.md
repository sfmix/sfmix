# Upgrading the edge gateways

`edge-gw.sfo02` and `edge-gw.fmt01` are AS12276's border routers. This is the procedure to upgrade one of them
remotely with little or no loss, and with a way back that needs nobody on site. Do one router per window, and leave
the other alone until the first has been checked.

## What an upgrade interrupts

| | While sfo02 reboots | While fmt01 reboots |
|---|---|---|
| VLAN 110 (login, portal, backup01) | Served by fmt01 | Served by sfo02 |
| Internet for AS12276 | Through Arelion at fmt01 | Through HE, DRT and AS40271 at sfo02 |
| Networks on one router only | NetBox, ns1, metrics and the looking glass are **down for about 2.5 minutes** | None of our core services |

ns1 is behind sfo02, so `sfmix.org` names may stop resolving during its reboot. Use IP addresses in every step after
the drain.

## How we get back if it fails

Three layers, all in place before the reboot:

1. **The old image stays the default.** The new one is booted once, through GRUB's `next_entry`. Any further reboot,
   whatever its cause, returns to the old image.
2. **A fallback timer inside the new image** reboots the router 20 minutes after boot unless it is cancelled. It is a
   plain systemd timer, so it works even when the VyOS config never loads.
3. **The serial console**, through the site's management gateway. On 1.5-sfmix-5 its login prompt appears only after
   the config has loaded, and the kernel prints nothing there. It helps with a router that booted but lost its
   network. It does not help with a boot that stalls earlier, which is why the timer is not optional.

Do not power cycle through the PDU at sfo02: the management gateway is on the same outlets.

## 1. Prepare

Nothing in this section affects traffic.

- Test the image in a VM with the router's real config. Keep the `system console` and `console-server` lines and
  emulate their USB serial ports. Stripping them from the VM test hid the fault that broke the first sfo02 attempt.
- Check that no serial port is used by both `service console-server` and `system console`. Edge gateways should have
  no `console-server` at all: that is the management gateway's job.
- Log in over the serial console, as described [below](#serial-console).
- `show configuration commands` must match `/config/config.boot`: whatever is unsaved is lost.
- Record a baseline to compare with: BGP sessions, OSPF and OSPFv3 neighbors, VRRP state, RPKI cache, WireGuard
  handshakes, MAC address and name of each NIC, and pings to a host on every attached network.
- Check that the other router is healthy: full tables, VRRP in `BACKUP`, and no BGP route swallowed by an aggregate:

  ```
  ip -6 route | grep '^blackhole' | grep -c 'proto bgp'    # must print 0
  ```

  If it is not 0, the subnet of some eBGP link is missing from OSPF or OSPFv3. iBGP does not rewrite next hops, so
  every eBGP link on either router has to be there, as passive.

## 2. Install the image, without booting it

Copy the ISO to the router and compare checksums. Then:

```
add system image /home/<user>/<image>.iso
```

Answer **no** to making it the default, and **yes** to copying the configuration and the SSH host keys. If this image
has already been booted here once, delete it and add it again, because that boot migrated its copy of the config.

As root, with `NEW` and `OLD` set to the image names:

```bash
P=/usr/lib/live/mount/persistence/boot; U=$P/$NEW/rw/etc/systemd/system
mkdir -p $U/timers.target.wants
cat > $U/upgrade-fallback.service <<'X'
[Unit]
Description=Reboot into the default (previous) image: upgrade was not accepted
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl reboot
X
cat > $U/upgrade-fallback.timer <<'X'
[Unit]
Description=Upgrade fallback, cancel with: systemctl disable --now upgrade-fallback.timer
[Timer]
OnBootSec=20min
AccuracySec=5s
[Install]
WantedBy=timers.target
X
ln -sf /etc/systemd/system/upgrade-fallback.timer $U/timers.target.wants/
systemd-analyze verify $U/upgrade-fallback.timer

# VyOS has no one-time boot of its own. This file makes GRUB honour next_entry.
cat > $P/grub/grub.cfg.d/21-oneshot-autoload.cfg <<'X'
if [ -n "${next_entry}" ]; then
    set default="${next_entry}"
    export default
    set next_entry=
    save_env next_entry
fi
X
grub-script-check $P/grub/grub.cfg.d/21-oneshot-autoload.cfg
id(){ grep -ohE 'uuid5-[0-9a-f-]+' $P/grub/grub.cfg.d/vyos-versions/$1.cfg | head -1; }
grub-editenv $P/grub/grubenv set next_entry=$(id $NEW)
sync
```

Before going on, check all of these:

- `grub-editenv $P/grub/grubenv list` shows the new image's ID.
- `grep 'set default' $P/grub/grub.cfg.d/20-*.cfg` shows the **old** image's ID, `$(id $OLD)`.
- `$P/$NEW/rw/opt/vyatta/etc/config/config.boot` is identical to `/config/config.boot`. Config that only the new
  version accepts can be edited into that copy now, which saves a second reboot.

## 3. Move the VLAN 110 and VLAN 105 gateways

**Only for sfo02**, which normally holds the four VRRP addresses at priority 110. fmt01 has 100. On **fmt01**, raise
all four groups, confirm, and do not save:

```
configure
set high-availability vrrp group SFMIX-PUBLIC-V4 priority 120
set high-availability vrrp group SFMIX-PUBLIC-V6 priority 120
set high-availability vrrp group HOSTED-CAIDA-V4 priority 120
set high-availability vrrp group HOSTED-CAIDA-V6 priority 120
commit-confirm 10
confirm
```

`commit-confirm` asks for confirmation, and an unconfirmed one **reboots the router**. Changing the priority on fmt01
keeps this step off the router that is about to be worked on.

## 4. Drain BGP

Everything here goes through `vtysh`, so it is never saved, and the reboot clears it. First write the undo script and
arm it, in case the session to the router is lost half way. It lives in `/run`, so write it again after any reboot.

The functions below are for sfo02. The route-map names and local preferences differ on fmt01: check
`show running-config` first.

```bash
peers(){ vtysh -c "show bgp ipv$1 unicast summary json" | python3 -I -c '
import json,sys
for p, x in json.load(sys.stdin)["peers"].items():
    if x["remoteAs"] not in (12276, 65000): print(p)'; }     # not iBGP, not our collectors
P4=$(peers 4); P6=$(peers 6)

bgp(){ vtysh -c "configure terminal" -c "router bgp 12276" "$@"; }
lp(){ vtysh -c "configure terminal" -c "route-map $1 permit $2" -c "$3"; }
out(){ for n in $P4; do bgp -c "address-family ipv4 unicast" -c "neighbor $n route-map $1-V4 out"; done
       for n in $P6; do bgp -c "address-family ipv6 unicast" -c "neighbor $n route-map $1-V6 out"; done; }
drain_maps(){ for f in 4 6; do vtysh -c "configure terminal" -c "route-map DRAIN-OUT-V$f permit 10" \
       -c "match large-community SFMIX-PUBLIC-AGGREGATES" -c "set as-path prepend 12276 12276 12276" \
       -c "set community 65535:0 additive"; done; }
undo(){ for n in $P4 $P6; do bgp -c "no neighbor $n shutdown"; done
        out SFMIX-OUT
        lp TRANSIT-HE-IN 130 "no set local-preference"; lp PEERING-IN 140 "no set local-preference"
        lp TRANSIT-DRT-IN 130 "set local-preference 50"; lp TRANSIT-SFMIX-IN 130 "set local-preference 120"
        for f in 4 6; do vtysh -c "configure terminal" -c "no route-map DRAIN-OUT-V$f"; done; }
```

Put the functions in `/run/drain-restore.sh`, with `P4` and `P6` written out as literal lists and `undo` as the last
line, then:

```
systemd-run --unit=drain-restore --on-active=15min /bin/bash /run/drain-restore.sh
```

Drain in this order, and let each step settle. Routes take minutes to move in the worst case.

1. **Outbound.** `set local-preference 10` with `lp` on `TRANSIT-SFMIX-IN 130`, `TRANSIT-DRT-IN 130`,
   `PEERING-IN 140`, then `TRANSIT-HE-IN 130`, about 7 seconds apart. Wait until nearly all routes point at the other
   router: `ip route | grep -c 'dev eth4.201'` close to 1 million.
2. **Inbound.** `drain_maps`, check that both maps have the `match` line, then `out DRAIN-OUT`. This prepends our ASN
   three times and adds the graceful-shutdown community (RFC 8326). It takes over 90 seconds: use `ServerAliveInterval`,
   and count 20 `route-map DRAIN-OUT` lines in the running config when it is done.
3. **Wait at least a minute**, then compare interface rates. Only a trickle should be left on the outside links.

## 5. Reboot

1. Check again that `next_entry` is set, the fallback timer is linked, and this router holds no VRRP address.
2. `systemctl stop drain-restore.timer`, or it may undo the drain.
3. `neighbor X shutdown` on every outside session, with HE last on sfo02, then the collector sessions.
4. The two iBGP sessions, then `sync` and `systemctl reboot`. Run this last part under `nohup`: it can cut your own
   session.

Expect SSH and the serial login after about 2.5 minutes. If nothing has come back after 5, look at the serial console
and at the port state on the switch, then **wait for the fallback** at 20 minutes. Intervening usually does more harm.

## 6. Check, then accept

You have until the fallback fires. Wait 40 seconds after SSH returns, because OSPF over the backbone needs that long.

- `show version` and `/tmp/vyos-config-status` (0 = the config loaded without errors).
- NIC names are on the same MAC addresses, and links are up.
- Everything in the baseline is back, and the blackhole count is 0 on **both** routers.
- `show rpki cache-connection` is connected, with prefixes. If not: `vtysh -c "rpki reset"`.
- The three aggregates are announced: 192.33.255.0/24, 2620:11a:b000::/44 and 2620:11a:b000::/48.
- A serial console login works on the new version.
- `bgp:session_up{device="edge-gw.<site>"}` is 1 for every session in Prometheus.

IPv6 pings from the router to hosts on VLAN 110 can fail for the first minute or two. The bridge gets a new MAC address
at each boot, and the hosts still have the old one cached. The VRRP address that they use as gateway is not affected.

If anything is wrong and not understood, reboot: the old image comes up. If all is well:

```
systemctl disable --now upgrade-fallback.timer
rm /etc/systemd/system/upgrade-fallback.{timer,service}; systemctl daemon-reload
set system image default-boot <new image>          # in operational mode
```

**Cancel the timer first.** Then set fmt01's four VRRP priorities back to 100 the same way as in step 3, check that
the router's saved config still equals the running one, and that no timer is left on either router. Keep the old image
until the next upgrade.

## Management gateways

The same method (sections 2, 5 and 6) works on the `mgmt-gw` routers, without the BGP drain. The differences:

- They are slower: expect about 5 minutes from reboot to SSH.
- **Check the GRUB menu first.** `grep -c '^load_env' /usr/lib/live/mount/persistence/boot/grub/grub.cfg` must print 1.
  If it prints 0, a 1.4 image is still installed, and VyOS keeps a legacy menu that ignores `next_entry`: the router
  reboots into the old version. To convert it, `delete system image` the 1.4 image, run
  `sudo /usr/libexec/vyos/system/grub_update.py`, check the result with `grub-script-check`, and reboot once into the
  current version before adding the new image. Check the 1.4 image for files
  worth keeping before deleting it.
- After any reboot, check `show version` before anything else.
- Then check `/tmp/vyos-config-status`: it must be 0. If it is 1, part of the config was rejected. Compare
  `/config/config.boot` with the running config to find it, and do not save before it is fixed.
- `mgmt-gw.sfo02` normally holds the shared management gateway (priority 110, fmt01 has 100). Before rebooting it,
  raise `SFMIX-MGMT-V4` and `SFMIX-MGMT-V6` to 120 on fmt01 with `commit-confirm`, do not save, and set them back after.
- After accepting, `set system console device ttyS0 kernel`, commit and save. Older versions reject this line. It puts
  the boot messages on the serial port at 115200.
- The `commit-confirm` question can take 20 seconds to appear.
- Rsyslog fails to resolve the log server during boot, and recovers by itself about a minute later.
  If it connected before the tunnels were up, it sends from the WAN address. The log server still names it
  correctly as long as NetBox has that address (alert `SyslogSenderUnmapped` if not). Restart rsyslog to move the
  logs back inside the tunnels; check with `sudo ss -ntp | grep rsyslogd`.

## Serial console

From the site's management gateway, by its out-of-band address so that it works while the edge gateway is down:

| Router | Port on `mgmt-gw.<site>` | Speed |
|---|---|---|
| edge-gw.sfo02 | `usb0b2p1.0` | 115200 |
| edge-gw.fmt01 | `usb0b1p1.0` | 9600 |

`console -M localhost -p 3109 <port>` attaches, and `Ctrl-E c .` detaches. Log out before detaching. There is no flow
control.

## Monitoring

Both routers report every BGP session over SNMP to Prometheus (job `snmp-bgp-edge`, rules in `bgp.rules.yml.j2`). This
needs `set system frr snmp bgpd`, which takes effect only at a reboot. `BgpUpstreamDown` and `BgpMetricsMissing` can
fire during an upgrade, but a drained reboot is usually shorter than their delay.

Never walk all of `1.3.6.1.3.5.1` on these routers: one of its tables is the entire BGP table.

## Record

| Date (UTC) | Router | Result |
|---|---|---|
| 2026-12-28 06:27 | fmt01 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in 2 min 20 s, no faults. |
| 2026-12-28 07:25 | sfo02 | **Failed.** The config load stalled in `system_console.py`. The fallback timer brought the old image back after 22 minutes, with sfo02's own networks down throughout. |
| 2026-12-28 08:00 | sfo02 | Same procedure, after removing `service console-server`. Back in 2 min 30 s. No loss to VLAN 110, and gaps of up to 6 s to some internet destinations. |
| 2026-12-28 18:02 | mgmt-gw.sfo02 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in 5 min, no faults. |
| 2026-12-28 18:16 | mgmt-gw.scl05 | 1.5-sfmix-3 to 1.5-sfmix-5. Back in 4 min, no faults. |
| 2026-12-28 18:26 | mgmt-gw.sjc02 | **Not upgraded.** It has a legacy GRUB menu, so it ignored `next_entry` and came back on 1.5-sfmix-3. |
| 2026-12-28 19:50 | mgmt-gw.sjc02 | 1.5-sfmix-3 to 1.5-sfmix-5, after converting the menu and rebooting once into 1.5-sfmix-3 (19:45). Back in 3 min 30 s, no faults. |
| 2026-12-28 20:17 | mgmt-gw.scl04 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in 3 min 40 s, no faults. rs-openbsd's BGP sessions and the k3s cluster were not affected. |
| 2026-12-28 20:28 | mgmt-gw.sfo01 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in 3 min 45 s, no faults. |
| 2026-12-28 20:36 | mgmt-gw.scl02 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in 3 min 35 s, no faults. cr1.scl02.transit's BGP sessions did not reset. |
| 2026-12-28 20:57 | mgmt-gw.sjc01 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in 4 min. The LLDP section was dropped at boot because it named `switch0`, which does not exist; restored without that line. cr1.sjc01.transit's BGP sessions did not reset. |
| 2026-12-28 21:20 | mgmt-gw.scl01 | 1.5-sfmix-2 to 1.5-sfmix-5, after converting the menu and rebooting once into 1.5-sfmix-2 (21:14). Back in 3 min 30 s, no faults. |
| 2026-12-28 21:33 | mgmt-gw.fmt01 | 1.5-sfmix-2 to 1.5-sfmix-5. Back in about 4 min, no faults. Log forwarding took a further 4 min to reconnect. |
| 2026-12-28 22:17 | mgmt-gw-new.sjc01 | 1.5-sfmix-4 to 1.5-sfmix-5. Back in 4 min 10 s, no faults. |

On sfo02, `service console-server` and `system console` both used `usb0b1p1.0`. In the failed boot, the VyOS config
daemon exited in the same second that the login console opened that port. We did not reproduce this in isolation, but
removing the console server was the only relevant change between the two attempts.
