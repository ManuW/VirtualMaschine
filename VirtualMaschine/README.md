# VirtualMaschine

> [!NOTE]
> **Designed & supervised by human, coded by AI.** 
> Please note: The codebase is currently under active development and has not yet undergone a full manual code review. Use at your own risk.

A native macOS app for creating and running Linux virtual machines with two engines: **Apple Virtualization** (in-process via `Virtualization.framework`) and **QEMU** (managed as a child process over QMP).

## Features

- **Two engines** — choose Apple Virtualization or QEMU when creating a VM; the engine is fixed afterwards.
- **Apple Virtualization VMs**
  - EFI boot from a Linux installer ISO, sparse disk images that grow on demand
  - Configurable CPU cores, memory, and disk size
  - Graphical display with automatic guest resolution changes (`virtio-gpu`), keyboard and pointing device
  - Audio output and microphone input, USB (XHCI), virtio console, serial log (`console.log`), virtio socket device
  - Shared host directories via VirtIOFS (read-only or read-write)
  - Networking: NAT, [vmnetd](https://github.com/ManuW/vmnetd) (Host-Only / Shared / Bridged), or an app-managed isolated virtual network
- **QEMU VMs**
  - ARM64 (HVF hardware acceleration or TCG) and x86_64 (TCG emulation)
  - EDK2 UEFI for ARM64 (per-VM variable store) and optionally for x86_64, SeaBIOS otherwise
  - Qcow2 and raw disks on VirtIO, IDE, or SATA buses; create new blank disks or import VMDK, VDI, raw, qcow2, and OVA files (converted to qcow2, original left untouched)
  - CPU and memory suggestions are read from OVA/OVF descriptors
  - Snapshots (create, restore, delete) for qcow2 disks via `qemu-img`
  - Direct kernel boot with optional initrd and kernel command line
  - Graphical (QEMU Cocoa window) or headless mode with serial console in the app
  - Network adapters: VirtIO, Intel e1000, Realtek RTL8139; NAT with optional host-port forwarding to guest SSH (port 22), [vmnetd](https://github.com/ManuW/vmnetd) networks (QEMU and Apple Virtualization guests share the same vmnet L2 segment), or an app-managed isolated virtual network
  - Audio (CoreAudio), USB, virtio-rng, virtio-balloon, shared directories via VirtIO 9p, extra raw QEMU arguments
- **Runtime controls** — start, pause, resume, graceful shutdown (with a fallback timeout), and force stop; a warning is shown when quitting with running VMs.
- **In-app console** — interactive console/serial tab for every VM, plus a display tab for Apple Virtualization VMs.

## Requirements

- macOS 27.2 or later (deployment target)
- Xcode with the macOS SDK
- [QEMU](https://www.qemu.org) only if you want to run QEMU-based VMs, for example `brew install qemu`
- [vmnetd](https://github.com/ManuW/vmnetd) only for Host-Only, Shared, or Bridged networking; NAT works without it

## Building

1. Open `VM.xcworkspace` in Xcode.
2. Select the `VirtualMaschine` scheme and run it (⌘R).
3. The app targets macOS 27.2 and uses automatic code signing; set your own team or signing identity if needed.

QEMU binaries are located automatically in Homebrew (`/opt/homebrew`, `/usr/local`), MacPorts (`/opt/local`), `/usr`, the app bundle, and `PATH`. You can also set a custom prefix or `bin` directory in **Settings → QEMU Installation**. Pointing the setting at a `qemu-system-*` binary only selects its prefix: the standard binary names are used, and if they are not found there the other locations are searched.

## Networking with vmnetd

Host-Only, Shared, and Bridged network interfaces are provided by [vmnetd](https://github.com/ManuW/vmnetd), a separate daemon that exposes a `vmnet` L2 network to both QEMU and Apple Virtualization guests.

Build and start it (requires root, since it uses `vmnet.framework`):

```sh
git clone https://github.com/ManuW/vmnetd.git
cd vmnetd
swift build -c release

sudo mkdir -p /var/run/vmnetd
sudo .build/release/vmnetd --mode host-only --name hostonly --socket-group staff
```

With the default network name `hostonly`, the daemon creates:

- `/var/run/vmnetd/hostonly.sock` — data socket for QEMU
- `/var/run/vmnetd/hostonly.ctl.sock` — control socket used by Apple Virtualization (VZ) guests and `vmnetctl`

Both sockets are `root:staff` with mode `0660` when started with `--socket-group staff`, so the app and QEMU run as your normal user. Defaults for host-only are subnet `192.168.168.0/24`, gateway `192.168.168.1`, and vmnet's built-in DHCP (`vmnet` is the only DHCP mode vmnetd supports).

In the VM wizard, select **Host-Only (vmnetd)**, **Shared (vmnetd)**, or **Bridged (vmnetd)** and enter the network name (leave empty for `hostonly`). A custom control socket path can be set per interface. For QEMU VMs it must end in `.ctl.sock`, because QEMU is pointed at the sibling data socket (`<name>.sock`). The daemon must be running before a VM with a vmnetd interface is started. One vmnetd process manages one network; start an additional instance with a different `--name` and `--mode` for each network you need.

To run vmnetd as a launch daemon instead of in the foreground:

```sh
sudo mkdir -p /opt/vmnetd/bin /var/log/vmnetd
sudo cp .build/release/vmnetd .build/release/vmnetctl /opt/vmnetd/bin/
sudo /opt/vmnetd/bin/vmnetctl install-daemon --name hostonly --mode host-only
# remove with:
sudo /opt/vmnetd/bin/vmnetctl uninstall-daemon --name hostonly
```

`vmnetctl status`, `vmnetctl clients`, `vmnetctl neighbors`, and `vmnetctl networks` inspect the running daemon. See the [vmnetd README](https://github.com/ManuW/vmnetd) for all modes and options.

## Isolated virtual networks

Isolated networks are app-managed L2 segments for VM-to-VM traffic (e.g. pentest labs). They do not use `vmnet.framework`, require no root daemon, and have no host attachment/NAT.

- Create and configure networks via the network button next to **+** in the VM list.
- Select **Isolated (VM-only)** on a VM network interface and pick the network.
- Apple Virtualization and QEMU VMs can share the same isolated network.
- Optional per-network DHCPv4 and DHCPv6/RA (no gateway/DNS by default). Leases are kept until the app quits or the DHCP settings change in a way that invalidates them.
- A network that is still used by a virtual machine cannot be deleted.
- The switch runs inside the app process, so an isolated network cannot be shared between two apps (use vmnetd for that).

## Usage

1. Click **+** and pick an engine.
2. Follow the wizard (name, media, hardware, networking, devices) and create the VM.
3. Start the VM from the toolbar and open the **Display** or **Console** tab.
   - Apple Virtualization launches the installer ISO through EFI. Remove the ISO after installation so the VM boots from its disk.
   - For QEMU headless VMs the console tab shows serial output; guests need a serial console configured (e.g. `console=ttyS0` on x86_64 or `console=ttyAMA0` on ARM64, most BSDs use `comconsole`, cloud images are preconfigured). Otherwise use SSH.
   - Shared directories for Apple Virtualization can be mounted in the guest with `mount -t virtiofs share /mnt`; QEMU 9p shares with `mount -t 9p -o trans=virtio <name> /mnt`.

## Storage

Each VM lives in its own folder under `~/Library/Application Support/VirtualMaschine/<UUID>/`:

- `vm.json` — persisted VM configuration (including engine-specific settings)
- `disk.img` — sparse disk image for Apple Virtualization VMs
- `efi-vars.bin` — EFI variable store for Apple Virtualization VMs
- `console.log` — serial log for Apple Virtualization VMs
- QEMU VMs keep their disk images (`*.qcow2`), `efi-vars.fd` (ARM64), `efi-vars-x86_64.fd` (x86_64 UEFI, only if QEMU ships `edk2-i386-vars.fd`), `qemu.log` (rotated to `qemu.log.1` above 10 MB), and `qemu.pid` (while running) in the same folder

Isolated network definitions are stored in `~/Library/Application Support/VirtualMaschine/networks.json` (the previous version in `networks.json.bak`). A `vm.json` or `networks.json` that cannot be read is reported at launch and left untouched.

Sockets are created at runtime:

- QMP and serial console: `$TMPDIR/vmq-<id>.sock` and `$TMPDIR/vms-<id>.sock` (`/tmp/` if the path would be too long)
- Isolated networks: `$TMPDIR/vmiso-VirtualMaschine/<id>.sock`, in a directory with mode `0700` (`/tmp/vmiso-<uid>-VirtualMaschine/` if the path would be too long)

If the app crashes or is killed, QEMU keeps running. On the next launch (or before the VM is started) the app recognises such an orphaned process by `qemu.pid` and stops it, which is equivalent to powering the guest off.

## Project Structure

```
VirtualMaschine/
  AppDelegate.swift            Quit handling for running VMs
  VirtualMaschineApp.swift     App entry point and Settings scene
  Models/
    VMConfiguration.swift      Shared VM configuration and device models
    QEMUConfiguration.swift    QEMU engine, architecture, and device options
    IsolatedNetwork.swift      Isolated virtual network configuration model
  Services/
    VMStore.swift              On-disk storage layout and JSON persistence
    VMLibrary.swift            In-memory VM library, validation, lifecycle
    VMRuntime.swift            Running VMs: VZVirtualMachine or QEMU process + QMP
    VZConfigurationBuilder.swift  Maps configuration to VZVirtualMachineConfiguration
    QEMUCommandBuilder.swift   Builds the QEMU launch arguments
    QEMUProcessSupervisor.swift  Finds and stops QEMU processes by pidfile
    VMNetdClient.swift         Attaches Apple Virtualization interfaces to vmnetd
    SocketUtilities.swift      Unix socket helpers
    QEMUInstallation.swift     Locates QEMU binaries, tools, and EDK2 firmware
    QEMUImageTools.swift       qemu-img disk creation, import, and snapshots
    QMPClient.swift            QEMU Machine Protocol client
    ConsoleSession.swift       Virtio serial and QEMU serial socket console
    IsolatedNetworkService.swift  In-app isolated L2 switch and VM attachments
    IsolatedNetworkDHCPv4.swift   Optional DHCPv4 for isolated networks
    IsolatedNetworkDHCPv6.swift   Optional DHCPv6/RA for isolated networks
  Views/
    Library/                   VM list sidebar and detail view (overview/display/console)
    Library/IsolatedNetworksView.swift  Network manager for isolated virtual networks
    Wizard/                    Setup wizards for both engines
    Runtime/VMDisplayView.swift  Hosts VZVirtualMachineView
    SettingsView.swift         QEMU installation path and firmware info
    ...
VirtualMaschineTests/          Swift Testing unit and integration tests
VirtualMaschineUITests/        UI tests
```

## Tests

Run the test suite in Xcode with ⌘U or:

```sh
xcodebuild test -workspace VM.xcworkspace -scheme VirtualMaschine -destination 'platform=macOS'
```

The installer integration test in `VMRuntimeIntegrationTests` only runs when a Linux installer ISO is available. Set `VM_TEST_ISO_PATH` to the ISO path, or place `debian-13.8.0-arm64-netinst.iso` in the repository root. QEMU tests that require a local QEMU installation are skipped when QEMU is not installed. Without the team's signing certificate, append `CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM=` to the command.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

[vmnetd](https://github.com/ManuW/vmnetd) is a separate project and is licensed under the Apache License 2.0.
