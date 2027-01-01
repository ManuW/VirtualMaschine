# vmnetd

> [!NOTE]
> **Designed & supervised by human, coded by AI.** 
> Please note: The codebase is currently under active development and has not yet undergone a full manual code review. Use at your own risk.

`vmnetd` is a custom daemon for macOS that connects **QEMU** and **Apple Virtualization.framework (VZ)** on the same `vmnet` L2 network.

## Two interfaces on one L2 segment

`vmnetd` exposes two Unix sockets per network:

- `/var/run/vmnetd/<name>.sock` – for QEMU (`SOCK_STREAM` with a 4-byte big-endian length header per Ethernet frame)
- `/var/run/vmnetd/<name>.ctl.sock` – control socket (JSON) and VZ attach via `SCM_RIGHTS`

Why two? QEMU expects length-prefixed frames over a stream socket, while `VZFileHandleNetworkDeviceAttachment` expects raw Ethernet frames over a packet-oriented FD (`SOCK_DGRAM`). With both interfaces on the same daemon, QEMU and VZ guests share one L2 segment and can talk to each other and the host.

## Status

Implemented: host-only/shared/bridged, QEMU socket, VZ attach, L2 switch/MAC learning, `vmnetctl`, config-file based operation, per-client throughput metering (1-minute samples), passive address observation (`leases`). See `PLAN.md` for scope and open items.

DHCP: vmnet built-in DHCPv4 (`dhcpMode: "vmnet"`, default) or no DHCP at all (`dhcpMode: "off"`, host-only mode only). An own DHCP server inside vmnetd (`custom`) is not implemented.

## Requirements

- macOS 26+ (developed/tested for macOS 27+)
- Xcode / SwiftPM
- Root privileges to start (vmnet)

## Build

```bash
cd vmnetd
swift build -c release
```

Binaries: `.build/release/vmnetd`, `.build/release/vmnetctl`

## Configuration

`vmnetd` can be started with CLI options or with a JSON config file (preferred):

```bash
sudo .build/release/vmnetd --config /var/lib/vmnetd/hostonly.json
```

Every option accepts `--opt value` and `--opt=value`; options override values from the config file.

Schema: `config.schema.json` (you can reference it in your config with `"$schema": "https://raw.githubusercontent.com/ManuW/vmnetd/main/config.schema.json"` or a local `./config.schema.json`).

Example:

```json
{
  "$schema": "https://raw.githubusercontent.com/ManuW/vmnetd/main/config.schema.json",
  "name": "hostonly",
  "mode": "host-only",
  "subnet": "192.168.168.0",
  "mask": "255.255.255.0",
  "gateway": "192.168.168.1",
  "dhcpEnd": "192.168.168.254",
  "dhcpMode": "vmnet",
  "socketGroup": "staff",
  "stateDir": "/var/run/vmnetd"
}
```

Notes:
- Unknown fields are currently ignored by the daemon.
- `config patch` updates the saved config file; the running daemon must be restarted to apply changes.
- `gateway` is the host's address on the network (vmnet's "start address"). vmnet's DHCP pool begins one address above it and ends at `dhcpEnd`, which must be in the same network (`mask`). `subnet` is informational.
- `dhcpStart` is **ignored** (still accepted, with a warning): vmnet cannot set the pool start independently of the gateway. Earlier versions used it as the host address; set `gateway` instead if you relied on that.
- In bridged mode the LAN provides addressing; `subnet`, `mask`, `gateway` and `dhcpEnd` are not used.
- `stateDir` must be owned by root and not be group/other-writable, including its parent directories (`/var/run`, group `daemon`, is fine).

## Start (foreground)

```bash
sudo mkdir -p /var/run/vmnetd
sudo .build/release/vmnetd --mode host-only --name hostonly --socket-group staff --dhcp vmnet
```

Defaults (host-only):

- Name: `hostonly`
- Subnet: `192.168.168.0/24`
- Gateway: `192.168.168.1`
- DHCP mode: `vmnet` (vmnet built-in DHCPv4)
- QEMU socket: `/var/run/vmnetd/hostonly.sock`
- Control socket: `/var/run/vmnetd/hostonly.ctl.sock`

## DHCP served by a guest (`--dhcp off`)

To let one of the VMs serve DHCPv4/DHCPv6, start a host-only network without vmnet's DHCP:

```bash
sudo .build/release/vmnetd --mode host-only --name hostonly --dhcp off
```

- vmnetd puts the interface on an isolated vmnet network (`vmnet_network_identifier_key`), on which vmnet provides no DHCP. The host gets the `gateway` address with `mask`; `dhcpEnd` is not used.
- The host does not get its address from your guest's DHCP server. Guests need no gateway on the host unless you want them to reach it.
- Give the server VM a static address in the same network (not the `gateway` address).
- `--dhcp off` is rejected in shared and bridged mode.
- `leases` ignores DHCP replies sent by guests (spoofing protection), so addresses show up there through ARP/NDP only.
- vmnetd does not configure IPv6. Whether vmnet sends router advertisements on such a network has not been checked; verify this before relying on your own RA/DHCPv6 setup (`tcpdump -i <bridge> icmp6`).

## QEMU

Point QEMU directly at the data socket (UDS):

```bash
qemu-system-aarch64 \
  -device virtio-net-pci,netdev=net0,mac=02:00:00:00:00:01 \
  -netdev stream,id=net0,server=off,addr.type=unix,addr.path=/var/run/vmnetd/hostonly.sock \
  ...
```

`-netdev stream` uses the same 4-byte big-endian length framing as the data socket.
No `sudo` is needed: only `vmnetd` runs as root. The sockets are `root:staff` with mode `0660`, so any user in the `staff` group can connect and QEMU runs as the normal user (see [Security](#security)).

Give every guest its own MAC address (`mac=…`). Without it, all QEMU instances use `52:54:00:12:34:56` and disturb each other; the daemon logs a warning when a MAC moves between clients.

Keep the guest MTU at 1500. Larger frames (up to 65549 bytes) are still switched between local clients but cannot be written to vmnet; a larger length prefix closes the connection.

Alternatively, `vmnetctl exec` connects to the data socket and passes it to the child process as fd 3:

```bash
.build/release/vmnetctl exec --name hostonly -- \
  qemu-system-aarch64 \
  -device virtio-net-pci,netdev=net0,mac=02:00:00:00:00:01 \
  -netdev socket,id=net0,fd=3 \
  ...
```

## VirtualMachines.app (VZ)

The app connects to the control socket, creates a `socketpair(AF_UNIX, SOCK_DGRAM, 0)`, sends an attach request with one FD via `SCM_RIGHTS`, and passes the other FD to `VZFileHandleNetworkDeviceAttachment`.

Attach request (JSON line over the control socket):

```json
{"cmd":"attach","name":"my-vm","role":"vz"}
```

Response:

```json
{"ok":true,"client_id":"...","name":"my-vm","mtu":1500,"max_packet_size":1514,"gateway":"192.168.168.1","mask":"255.255.255.0"}
```

`gateway` and `mask` are omitted in bridged mode. Errors are `{"ok":false,"error":"...","code":"..."}`.

The passed FD must be a connected `AF_UNIX`/`SOCK_DGRAM` socketpair end. `role` may be omitted or `"vz"`. Control characters are removed from `name`, which is cut to 128 characters. Closing the other end of the socketpair detaches the client (within a few seconds if the network is idle).

## Control protocol

One JSON object per line (max. 64 KiB) on the control socket. Read until the newline, and use a timeout. Idle connections are closed after 120 s.

| Command | Root only | Notes |
| --- | --- | --- |
| `ping` | | |
| `version` | | `version` (daemon), `protocol_version` (currently 2) |
| `status` / `stats` | | also `version`, `protocol_version`, effective `vmnet_start_address` / `vmnet_end_address` / `vmnet_subnet_mask`, `mtu`, `vmnet_write_errors`, `vmnet_oversize_drops` |
| `clients` | | each entry includes its learned `macs` |
| `neighbors` | | `source` is `learned` (a client) or `vmnet` (host, gateway, LAN) |
| `leases` / `leases.list` | | observed addresses, with `addressLastSeen` per address |
| `config.get` | | |
| `attach` | | see above |
| `config.patch` / `config.set` | yes | |
| `shutdown` | yes | |

Root-only commands from other users fail with `"code":"permission_denied"`. `dhcp_v4_active` reports whether vmnet's DHCPv4 is serving (`false` with `dhcpMode: "off"`, even if a guest serves DHCP); `dhcp_v6_active` and `ra_active` are always `false` because vmnet does not report them.

## vmnetctl

```bash
vmnetctl status
vmnetctl clients
vmnetctl leases
vmnetctl neighbors
vmnetctl networks
vmnetctl config get
sudo vmnetctl config patch --json '{"dhcpEnd":"192.168.168.200"}'
sudo vmnetctl shutdown
vmnetctl version
vmnetctl exec --name hostonly -- <qemu-cmd> ...
```

Useful notes:
- `clients` includes cumulative counters and 1-minute throughput samples/history (daemon-side).
- `leases` shows passively observed addresses (ARP, DHCPv4 ACK, IPv6/NDP). Addresses expire after 1 h without traffic. It is a hint derived from guest traffic, not an authoritative lease table.
- `config patch` writes the config file and reports `restart_required`; restart the daemon to apply. It requires root and a daemon started with `--config`.
- `networks` shows for each control socket whether a daemon is listening.

## Optional: LaunchDaemon

```bash
sudo mkdir -p /opt/vmnetd/bin /var/log/vmnetd
sudo cp .build/release/vmnetd .build/release/vmnetctl /opt/vmnetd/bin/
sudo /opt/vmnetd/bin/vmnetctl install-daemon --name hostonly --mode host-only --dhcp vmnet
# remove:
sudo /opt/vmnetd/bin/vmnetctl uninstall-daemon --name hostonly
```

`install-daemon` writes a config file (default: `/var/lib/vmnetd/<name>/config.json`) and creates a LaunchDaemon plist that starts `vmnetd --config <path>`. It reloads an already installed job.

An existing config file is **kept**; options that differ from it are ignored with a warning. Use `--force` to replace it with defaults plus the given options (`--mode`, `--interface`, `--subnet`, `--mask`, `--gateway`, `--dhcp-end`, `--dhcp`, `--socket-group`, `--state-dir`).

Stop a foreground `vmnetd` with the same name first; only one instance per name and state directory can run.

The job uses `KeepAlive: {SuccessfulExit: false}`: launchd restarts the daemon after a crash or failed start, but not after `vmnetctl shutdown` or a clean signal exit. Start it again with `sudo launchctl kickstart system/dev.ai.mawe.vmnetd.<name>`. A restart disconnects all clients.

Plist template: `deploy/dev.ai.mawe.vmnetd.hostonly.plist`

## Notes

- The daemon requires root privileges (vmnet.framework).
- One process = one network = one vmnet interface.
- The daemon performs its own L2 forwarding/MAC learning so VM↔VM traffic works even with macOS `PRIVATE` bridge flags.
- To use it without `sudo` from the app: socket group (`--socket-group staff`) and mode `0660`.
- Limits: 64 network clients, 64 control connections (16 per non-root user).

## Security

On macOS `staff` is the primary group of **all** local users. With the default `socketGroup`, every local user can therefore join the network through either socket (send frames, spoof addresses, receive broadcast traffic), use up the client limit, and read `status`, `clients`, `leases` and the config. `shutdown` and `config.patch` require root (checked with `getpeereid`).

On a shared Mac use a dedicated group instead (log in again afterwards):

```bash
sudo dseditgroup -o create vmnetd
sudo dseditgroup -o edit -a "$USER" -t user vmnetd
sudo .build/release/vmnetd --socket-group vmnetd
```

## Credits & License

`socket_vmnet` served as the template/inspiration for this project.

`vmnetd` is licensed under the Apache License 2.0 (see `LICENSE`). See `NOTICE` for attribution details.
