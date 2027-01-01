# Virtual Maschine

Run virtual machines under macOS.

`vmnetd` is a custom daemon for macOS that connects **QEMU** and **Apple Virtualization.framework (VZ)** on the same `vmnet` L2 network.

A native macOS app for creating and running Linux virtual machines with two engines: **Apple Virtualization** (in-process via `Virtualization.framework`) and **QEMU** (managed as a child process over QMP).
