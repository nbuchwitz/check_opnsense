# check_opnsense

Icinga check command for OPNsense firewalls via API

[![Linter](https://github.com/nbuchwitz/check_opnsense/actions/workflows/lint.yml/badge.svg)](https://github.com/nbuchwitz/check_opnsense/actions/workflows/lint.yml)
[![Tests](https://github.com/nbuchwitz/check_opnsense/actions/workflows/test.yml/badge.svg)](https://github.com/nbuchwitz/check_opnsense/actions/workflows/test.yml)
![Python 3.9 to 3.15](https://img.shields.io/badge/Python-3.9_to_3.15-blue?logo=python)

- [Quick start](#quick-start)
- [Check modes](#check-modes)
- [Installation](#installation)
- [API user](#api-user): [privileges](#privileges), [key file](#key-file), [test the setup](#test-the-setup)
- [Icinga 2](#icinga-2)
- [Command line](#command-line): [options](#common-options), [thresholds](#thresholds), [filters](#filters)
- [Checks in detail](#checks-in-detail): [resources](#resources), [network](#network), [VPN](#vpn), [system](#system)
- [Troubleshooting](#troubleshooting)

## Quick start

1. [Install](#installation) the check command on your monitoring host.
2. Create an [API user](#api-user) and copy its [key file](#key-file) to the monitoring host.
3. Test the connection, the API key and the privileges:
   ```
   ./check_opnsense.py -H <HOSTNAME> --credentials-file <KEY_FILE> --check-setup
   ```
4. Run your first check:
   ```
   ./check_opnsense.py -H <HOSTNAME> --credentials-file <KEY_FILE> -m memory
   [OK] Memory usage is 34.0% | memory=34.0%;80.0;90.0;0;100
   ```
5. Add the checks to [Icinga 2](#icinga-2).

## Check modes

| Mode | Checks |
|------|--------|
| [`carp`](#carp) | State of the CARP addresses |
| [`certificate`](#certificate) | Expiry of the certificates in use |
| [`cpu`](#cpu-load) | CPU usage |
| [`disk`](#disk) | Usage of the file systems |
| [`gateways`](#gateways) | Status, packet loss and latency of the gateways |
| [`interfaces`](#interfaces) | Link state of the enabled interfaces |
| [`ipsec`](#ipsec) | IPsec tunnels |
| [`load`](#cpu-load) | Load averages |
| [`memory`](#memory-swap) | Memory usage |
| [`openvpn`](#openvpn) | OpenVPN servers and clients |
| [`pf-states`](#pf-states) | Usage of the firewall state table |
| [`services`](#services) | State of the services |
| [`swap`](#memory-swap) | Swap usage |
| [`system-status`](#system-status) | Problems reported by OPNsense, like crashes |
| [`temperature`](#temperature) | Temperature sensors |
| [`updates`](#updates) | Available updates |
| [`uptime`](#uptime) | Time since the last boot |
| [`wireguard`](#wireguard) | WireGuard peers |

## Installation

The check command supports **Python 3.9 through 3.15** and needs the module `requests`.

### Packages

Each [release](https://github.com/nbuchwitz/check_opnsense/releases) since 1.0.0 provides packages for Debian/Ubuntu and RHEL and its open source derivatives.

Install the latest one on Debian 12, Ubuntu 22.04 and newer:

```
url=$(wget -qO- https://api.github.com/repos/nbuchwitz/check_opnsense/releases/latest | grep -o 'https://[^"]*_all\.deb')
file=${url##*/}
wget -O "$file" "$url" && apt install "./$file"
```

On RHEL 9, Rocky Linux 9, AlmaLinux 9 and newer:

```
dnf install $(curl -s https://api.github.com/repos/nbuchwitz/check_opnsense/releases/latest | grep -o 'https://[^"]*\.noarch\.rpm')
```

The packages install the check plugin into `/usr/lib/nagios/plugins`, or `/usr/lib64/nagios/plugins` on RHEL and its derivatives. The [Icinga 2](#icinga-2) examples are installed into `/usr/share/doc/check-opnsense/icinga2`.

The packages have GitHub build attestations. To verify one before the installation, download it from the release and use the [GitHub CLI](https://cli.github.com):

```
gh attestation verify <PACKAGE> --repo nbuchwitz/check_opnsense
```

### Manual installation

Copy `check_opnsense.py` to the plugin directory and install the Python module:

| System | Command |
|--------|---------|
| Debian, Ubuntu | `apt install python3 python3-requests` |
| Rocky Linux, AlmaLinux | `dnf install python3 python3-requests` |
| Others | `pip3 install requests` |

## API user

1. Create a user for the monitoring in *System: Access: Users*.
2. Assign `System: Deny config write` and the [privileges](#privileges) of the modes you want to use.
3. Add an API key. OPNsense downloads the [key file](#key-file), you cannot retrieve the secret later.

### Privileges

| Privilege | Needed for |
|-----------|------------|
| `Diagnostics: System Activity` | `cpu`, `load` |
| `Interfaces: Virtual IPs: Status` | `carp` |
| `Lobby: Dashboard` | `disk`, `memory`, `pf-states`, `swap`, `temperature`, `uptime` |
| `Status: Interfaces` | `interfaces` |
| `Status: IPsec` | `ipsec` |
| `Status: OpenVPN` | `openvpn` |
| `Status: Services` | `services` |
| `System: Firmware` | `updates` |
| `System: Gateways` | `gateways` |
| `System: Status` | `system-status`, [more](#system-status) to see all messages |
| `System: Trust: Certificates` | `certificate` |
| `VPN: WireGuard: Status` | `wireguard` |

**Always assign `System: Deny config write` as well.** It makes the configuration read-only for the API user and does not affect the checks.

Even then, these privileges allow more than monitoring, also to anyone who gets the key:

- `System: Firmware`: install packages, reboot and power off
- `Status: Services`, `Status: IPsec`, `Status: OpenVPN` and `VPN: WireGuard: Status`: stop services or disconnect tunnels
- `Status: Interfaces`: reset interfaces
- `Interfaces: Virtual IPs: Status`: change the CARP status
- `System: Trust: Certificates`: export private keys

Leave out these modes if you do not want this, or use a second user for `updates`.

### Key file

The key file is the preferred way to log in. Only the user of your monitoring system should be able to read it, for example `nagios` on Debian or `icinga` on RHEL:

```
install -D -m 0600 -o nagios <DOWNLOADED_FILE> /etc/icinga2/opnsense/<HOSTNAME>.txt
```

The file contains the key and the secret as `key=<KEY>` and `secret=<SECRET>`. Pass it with `--credentials-file`.

You can also set the environment variables `OPNSENSE_API_KEY` and `OPNSENSE_API_SECRET`. Avoid `--api-key` and `--api-secret`, they expose the secret in the process list.

### API certificate

If your monitoring host does not trust the certificate, export its CA from OPNsense and set the file with `--ca-file`. The certificate has to contain the name or IP address you use as hostname.

With `--insecure`, an attacker in the network can read the credentials.

### Test the setup

`--check-setup` tests the connection, the API key and the privileges. For problems it shows hints:

```
./check_opnsense.py -H <HOSTNAME> --credentials-file <KEY_FILE> --check-setup
OK       Connected to opnsense.example.com
OK       Certificate is valid
OK       API key is accepted
OK       OPNsense 26.1.8-amd64

Privileges:
WARNING  System: Firmware is missing
         needed for updates
OK       Status: IPsec
         needed for ipsec
...
```

The exit code is 1 if anything failed. Missing privileges are only a warning, unless you select a mode with `-m`.

## Icinga 2

The `icinga2` directory contains the check command (`command.conf`) and sample hosts and services (`service.conf`).

## Command line

### Common options

| Option | Description |
|--------|-------------|
| `-H`, `--hostname` | Hostname or IP address of the firewall |
| `-p`, `--port` | Port of the API (default: 443) |
| `--credentials-file` | [Key file](#key-file) with the API key and secret (preferred) |
| `--api-key`, `--api-secret` | API key and secret, visible in the process list |
| `-t`, `--timeout` | Timeout of an API request in seconds (default: 30) |
| `--ca-file` | File with the CA of the [certificate](#api-certificate) |
| `-k`, `--insecure` | Do not verify the certificate |
| `--check-setup` | [Test the setup](#test-the-setup) |
| `-m`, `--mode` | [Check mode](#check-modes) |
| `-w`, `--warning` | Limit for WARNING, see [thresholds](#thresholds) |
| `-c`, `--critical` | Limit for CRITICAL |
| `-f`, `--filter` | Names to skip, see [filters](#filters) |
| `--filter-regex` | Skip all names which match a regular expression |
| `-i`, `--include` | Names to check, everything else is skipped |
| `-v`, `--verbose` | Also list the skipped items |

List all options with `./check_opnsense.py --help`.

### Thresholds

A value equal to the limit alerts. These modes accept `-w` and `-c`, all others reject them:

| Mode | Unit | WARNING | CRITICAL |
|------|------|--------:|---------:|
| `cpu`, `disk`, `memory`, `pf-states`, `swap` | Percent | 80 | 90 |
| `load` | Load average | 3 | 4 |
| `temperature` | °C | 80 | 90 |
| `wireguard` | Seconds since the last handshake | 300 | 300 |
| `certificate` | Remaining days, lower limit | 30 | 7 |
| `uptime` | Seconds, lower limit | | |

If you set only one limit, the other keeps its default. The limit for CRITICAL must not be less strict than the one for WARNING.

### Filters

Skip items with a comma separated list of names, or with a regular expression:

```
./check_opnsense.py ... -m disk -f "/, /tmp" -v
[OK] Disk space is ok | /var=4%;80.0;90.0;0;100
[OK] /var has 190G of 200G (96.0%) free disk space
--- FILTERED ---
[FILTER] / is excluded

./check_opnsense.py ... -m interfaces --filter-regex "igb[1-9]"
[OK] 1 interface(s) are up | interfaces_up=1 interfaces_down=0
[OK] interface igb0 (WAN) is up
```

To check only some items, list them with `--include`. The filters still apply to them.

If nothing is left to check, the result is UNKNOWN. Only `system-status` stays OK.

## Checks in detail

The examples leave out the connection options `-H` and `--credentials-file`.

### Resources

#### `cpu`, `load`

`load` compares each of the three averages with the limits.

```
./check_opnsense.py ... -m cpu
[OK] CPU usage is 0.4% | cpu_usage=0.4%;80.0;90.0;0;100

./check_opnsense.py ... -m load
[OK] Load is ok. | load1=2.06;3.0;4.0;0 load5=0.74;3.0;4.0;0 load15=0.29;3.0;4.0;0
[OK] load1 is 2.06
[OK] load5 is 0.74
[OK] load15 is 0.29
```

#### `memory`, `swap`

The ARC (ZFS cache) does not count as used memory, since the system can reclaim it. The limits for `swap` apply to the total usage of all devices.

```
./check_opnsense.py ... -m memory -w 35 -c 50
[WARNING] Memory usage is 39.0% | memory=39.0%;35.0;50.0;0;100 arc_size=199MB
Additional memory used for ARC: 199MB

./check_opnsense.py ... -m swap
[OK] Total swap usage is 10.0% | /dev/gpt/swapfs=10.0%;80.0;90.0;0;100
Swap usage on /dev/gpt/swapfs is 10.0%
```

#### `disk`

Checks all file systems. Skip one with `--filter <MOUNTPOINT>`.

```
./check_opnsense.py ... -m disk
[WARNING] Disk space is low on 1 disk(s) | /=85%;80.0;90.0;0;100 /var=4%;80.0;90.0;0;100
[WARNING] / has only 30G of 200G (15.0%) free disk space
[OK] /var has 190G of 200G (96.0%) free disk space
```

#### `pf-states`

```
./check_opnsense.py ... -m pf-states
[OK] State table usage is 1.5% (12034 of 803000) | usage=1.5%;80.0;90.0;0;100 states=12034;;;0;803000
```

#### `temperature`

```
./check_opnsense.py ... -m temperature
[OK] Highest temperature is 52.0 °C | hw.acpi.thermal.tz0=27.9;80.0;90.0 dev.cpu.0.temperature=52.0;80.0;90.0
[OK] hw.acpi.thermal.tz0 is 27.9 °C
[OK] dev.cpu.0.temperature is 52.0 °C
```

#### `uptime`

There are no default limits. Set a lower limit in seconds to alert after a reboot:

```
./check_opnsense.py ... -m uptime -w 3600
[WARNING] Uptime is 00:05:10 | uptime=310s;3600.0:;;0
```

### Network

#### `carp`

By default, both MASTER and BACKUP are fine. Any other state is CRITICAL. Maintenance mode and a firewall which demoted itself are a WARNING.

```
./check_opnsense.py ... -m carp
[OK] 2 CARP address(es) are ok
[OK] 192.0.2.10 on WAN (VHID 1) is MASTER
[OK] 10.0.0.1 on LAN (VHID 2) is MASTER
```

To get a WARNING after a failover, set `--expected-carp-state master` on the primary and `backup` on the secondary firewall.

#### `gateways`

Loss and latency above the limits configured in OPNsense are a WARNING. A gateway which is down is CRITICAL.

```
./check_opnsense.py ... -m gateways
[WARNING] Gateways with problems: LTE_GW | WAN_GW_loss=0.0%;;;0 WAN_GW_delay=12.3ms;;;0 LTE_GW_loss=14.0%;;;0 LTE_GW_delay=48.1ms;;;0
[OK] WAN_GW is Online, loss 0.0 %, delay 12.3 ms
[WARNING] LTE_GW is Packetloss, loss 14.0 %, delay 48.1 ms
```

Gateways without monitoring always count as online.

#### `interfaces`

Checks all interfaces which are enabled in OPNsense. Filter them by device, description or identifier (like `opt1`).

```
./check_opnsense.py ... -m interfaces
[CRITICAL] 1 interface(s) are down | interfaces_up=1 interfaces_down=1
[OK] interface igb0 (WAN) is up
[CRITICAL] interface igb1 (LAN) is down
```

### VPN

#### `ipsec`

A tunnel which is not connected or has no phase 2 is a WARNING.

```
./check_opnsense.py ... -m ipsec
[WARNING] IPsec tunnels not connected: headquarter | tunnels_connected=1 tunnels_disconnected=1
[OK] remote-office is connected
[WARNING] headquarter is connected, but has no phase 2
```

Skip connections for mobile clients and tunnels which only start on demand with `--filter`. Without any tunnel the result is UNKNOWN, because OPNsense also lists none if the IPsec service is stopped.

#### `openvpn`

`client_sessions` is the number of clients connected to the servers.

```
./check_opnsense.py ... -m openvpn
[CRITICAL] OpenVPN instances down: branch | instances_up=1 instances_down=1 client_sessions=2
[OK] server road-warrior is up
[CRITICAL] client branch is down (reconnecting)
```

#### `wireguard`

The limits are the seconds since the last handshake.

```
./check_opnsense.py ... -m wireguard
[CRITICAL] 1/2 WireGuard peers are offline | peers_online=1 peers_offline=1
[OK] Peer host1 is online (192.0.2.4:35376, last handshake 60s ago)
[CRITICAL] Peer host2 is offline (192.0.2.5:34376, last handshake 812s ago)
```

Idle peers do not repeat the handshake. Set a keepalive or raise the limits for them.

### System

#### `certificate`

Checks all certificates which are used in the configuration.

```
./check_opnsense.py ... -m certificate
[WARNING] 1 certificate(s) are expired or expire soon | 'Web GUI'=12;30.0:;7.0: vpn=300;30.0:;7.0:
[WARNING] Web GUI expires in 12 day(s)
[OK] vpn expires in 300 day(s)
```

#### `services`

A stopped service is CRITICAL. Filter services by name (`dpinger`) or ID (`dpinger/WAN`).

```
./check_opnsense.py ... -m services
[CRITICAL] 1 service(s) stopped: ddclient (ddclient) | services_running=2 services_stopped=1
[OK] Cron (cron) is running
[OK] Gateway WAN (dpinger/WAN) is running
[CRITICAL] ddclient (ddclient) is stopped
```

OPNsense shows some services, such as WireGuard, as running without checking them.

#### `system-status`

Checks the status messages of the web interface. Notices do not alert.

```
./check_opnsense.py ... -m system-status
[CRITICAL] OPNsense reports 1 problem(s)
[CRITICAL] Crash Reporter: An issue was detected and can be reviewed using the firmware crash reporter.
```

OPNsense hides messages about pages the API user may not open, so the result can be OK despite a problem. Assign these privileges to see all messages:

| Privilege | Messages |
|-----------|----------|
| `System: Crash Reporter` | Crashes and PHP errors |
| `Diagnostics: Log: Firewall: General` | Firewall rules which fail to load |
| `Services: Unbound` | Incompatible blocklist |

#### `updates`

Available updates are a WARNING, or CRITICAL if they require a reboot.

```
./check_opnsense.py ... -m updates
[WARNING] There are 14 updates available, total download size is 64.8MiB. | upgrade_packages=14 reinstall_packages=0 remove_packages=0 available_updates=14
```

- The check uses the last result stored by OPNsense. If it is older than a day, OPNsense contacts its mirror first. Increase the timeout with `-t` if this takes too long.
- A failed update check is UNKNOWN, for example with an expired subscription.

## Troubleshooting

Start with [`--check-setup`](#test-the-setup).

| Message | Solution |
|---------|----------|
| `Could not connect to OPNsense: Failed to resolve hostname` | Verify that your DNS server can resolve the hostname. |
| `Could not connect to OPNsense: Certificate validation failed` | Check the reason in parentheses and the CA set with `--ca-file`, see [API certificate](#api-certificate). |
| `Could not connect to OPNsense: Proxy connection failed` | Check `HTTP_PROXY` and `HTTPS_PROXY`. |
| `API request was redirected` | Set the hostname and port to the target of the redirect. |
| `Could not fetch data from API: invalid API key or secret` | Check the [key file](#key-file) and that the API user is not disabled. |
| `Could not fetch data from API: Access denied` | Assign the [privilege](#privileges) from the message to the API user. |
| `No ... found` | There is nothing to check. Look for typos in the [filters](#filters). |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Thanks to [everyone who contributes](https://github.com/nbuchwitz/check_opnsense/graphs/contributors) to `check_opnsense`.
