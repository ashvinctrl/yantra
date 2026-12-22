# PANIX benchmark

[PANIX](https://github.com/Aegrah/PANIX) is an open-source toolkit that
installs Linux persistence for detection testing. `bench.sh` runs each of its
modules, one after another, and scans with yantra after each one.
`analyze.py` then reports, per module, whether a new or changed entry at
`low` or above appeared.

PANIX is not included here. Read it before you run it.

## Sandbox

PANIX runs as root and writes to system files, so `bench.sh` never lets it
touch the host:

- private mount, network, PID, IPC and UTS namespaces (the network namespace
  has only `lo`, so nothing can connect out)
- an overlay of `/` whose writable layer is a scratch directory; the host's
  files are the read-only lower layer
- PANIX runs `chroot`ed into the overlay with no `/proc`, `/sys` or `/dev`,
  under `setpriv` with a capability bounding set that leaves out module
  loading, BPF, mount, chroot, raw I/O, ptrace, mknod and reboot
- services are stopped from starting (`policy-rc.d`), and everything left
  running is killed before the overlay is unmounted and the scratch
  directory removed

Packages that some modules need (at, auditd, acpid, cups, fail2ban, gdb,
inetd, needrestart, snmpd, patchelf, samba, NetworkManager, bc, polkit,
postfix, dracut) are installed into the overlay only, from `.deb` files
fetched beforehand without installing them on the host:

```
mkdir -p /root/panix-debs/partial
apt-get install --download-only -y -o Dir::Cache::archives=/root/panix-debs \
  at auditd acpid cups-daemon fail2ban gdb openbsd-inetd needrestart snmpd \
  patchelf samba network-manager bc polkitd pkexec libpam0g-dev postfix dracut-core
```

## Run

```
sudo ./bench.sh ./yantra /path/to/PANIX/panix.sh modules.tsv /root/panix-debs out/
python3 analyze.py out -v
```

`modules.tsv` gives each module the arguments from its own `--examples`
text, with a TEST-NET address (203.0.113.7) as the callback. A few modules
appear twice to cover a second mode.
