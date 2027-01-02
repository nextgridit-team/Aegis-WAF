# Aegis on Proxmox VE

> **Not yet tested on a real Proxmox VE host.** The Proxmox part of the installer is covered by tests with stand-ins for the Proxmox commands, and the steps that run inside the guest were tried in a throwaway Debian environment; nobody has run it on a real Proxmox VE host yet. Please [report](https://github.com/nextgridit-team/Aegis-WAF/issues) anything that differs.

The one-line install command also works in the shell of a Proxmox VE host. It notices Proxmox, shows a plan, asks once, creates a new unprivileged container for Aegis, installs Docker inside it and runs the normal Aegis installer there. Nothing is installed or changed on the Proxmox host itself: no Docker, no package, and no change to its network, firewall, storage or repositories. Other guests on the host are never touched.

## Install

Sign in on the Proxmox VE host as `root` (for example with `ssh root@your-proxmox`) and run the same line as on any other computer:

```sh
curl -fsSL https://raw.githubusercontent.com/nextgridit-team/Aegis-WAF/main/install.sh | sh
```

The script recognizes the host, reads the Proxmox storage, bridges and templates, shows the full plan and asks `Create the container and install Aegis in it? [y/N]`. Answer `y` to continue. `--yes` skips the question, and `--dry-run` shows the plan and changes nothing. The run ends with the dashboard address and the setup code, like every other install.

`--target proxmox` chooses this path by hand; it also works on a Proxmox VE host that itself runs as a virtual machine, which automatic detection leaves alone. `--target docker` uses Docker on the host itself instead, even on a Proxmox host.

### What it creates

| Part | Default | Option |
| --- | --- | --- |
| Container | next free ID, named `aegis-waf` | `--vmid <id>` |
| Disk | 10 GB on a storage with enough room (`local-lvm` when it fits) | `--disk <GB>`, `--storage <name>` |
| Template | Debian 12 standard template when available, else the newest Debian template; downloaded first if missing | |
| Network | bridge `vmbr0`, address by DHCP | `--bridge <name>` |
| Memory | 2048 MB | `--memory <MB>` |
| Processor | 2 cores | `--cores <count>` |
| Start | automatic when the Proxmox host starts | |

The container disk needs the chosen disk size plus 1 GB free on the storage. If several storages or bridges fit, the script asks which one to use; with no terminal it uses the default and says which. On a cluster node the container is created on the node where you run the command. The container has no root password: open a shell in it from the Proxmox host with `pct enter <id>` (or open the host's Shell in the Proxmox web interface and run that there).

### Container or virtual machine

The installer creates an unprivileged LXC container, not a small virtual machine:

- **Lighter.** It shares the Proxmox host's kernel, so the guest's 2 GB memory limit is all the memory it uses, and host kernel security updates take effect for it straight away.
- **No login secret.** The script runs commands inside the container with `pct exec` from the host, so no root password or SSH key is set, written or passed on any command line.
- **Real visitor addresses.** The container has its own address on the bridge, so Aegis sees visitors' own addresses and answers on ports 80 and 443 directly.

The Proxmox manual calls unprivileged containers safe by design and the default when creating one, and notes that a virtual machine isolates the kernel better. The container stays unprivileged, so root inside it maps to an unprivileged user on the host. It gets only the two features Docker needs, and nothing else:

- `nesting=1` lets Docker set up its own containers, mount `/proc` and `/sys` inside them and use its AppArmor profile.
- `keyctl=1` lets Docker use the kernel keyring in an unprivileged container, which Proxmox's manual names as required for Docker.

It is not a privileged container and has no host folder, device or extra capability. Its root disk size, memory and processor count are the limits in the table above.

## What runs where

`install.sh` downloads `scripts/install-proxmox.sh` from the same version, checks it, and runs it on the host. That script only reads Proxmox's own state (`pct list`, `pvesm status`, `pvesh get /cluster/nextid`, `pveam list`) and creates and starts the new container. Inside the container it installs `ca-certificates`, `curl` and Docker from Docker's official installer, then runs the same `install.sh` with the same version. Aegis follows `latest` unless you pass `--version`.

The keys are created inside the container in `/root/aegis-waf/secrets`, and the setup code is printed on your terminal. No password or setup code appears on a command line, in a world-readable file or in a Proxmox task log.

If something fails halfway, the script removes only the container this run created, and only after checking that it still carries the Aegis marker. A container that already holds Aegis files is left in place with a message saying how to inspect or remove it.

Running the same line again on the host finds the existing container and shows how to open, update and remove it; it does not create a second one.

## Update

Back up first (see below). The installer inside the container prints the update command. Run it on the Proxmox host:

```sh
pct exec <id> -- sh -c 'cd /root/aegis-waf && docker compose up -d --pull always --no-deps --wait app'
```

Replace `<id>` with the container ID (shown in `pct list` and in the plan). This pulls the newest build of the image tag in `/root/aegis-waf/.env` and keeps the keys, settings and database. To change the version tag, edit `AEGIS_IMAGE` in `/root/aegis-waf/.env` inside the container (open a shell with `pct enter <id>`) first, as described in [Choose an image tag and update](getting-started.md#choose-an-image-tag-and-update).

## Back up and restore with Proxmox

A Proxmox container backup includes the whole root disk, which holds the PostgreSQL database inside Docker, the keys in `/root/aegis-waf/secrets` and the configuration. Keep the backup private: it contains the keys and the traffic history.

Back up the container to a backup storage configured in Proxmox:

```sh
vzdump <id> --storage <backup-storage> --mode snapshot --compress zstd
```

Restore it as a new container on the same or another node, choosing a free ID and a storage:

```sh
pct restore <new-id> <backup-file> --storage <name>
pct start <new-id>
```

If the restored container gets a new address, open `https://<address>:9090/` in a browser and accept Aegis's certificate warning once. The keys are the same, so the administrator account and database work as before. To keep a separate copy of the keys, copy `/root/aegis-waf/secrets` from the container with `pct enter <id>` to another computer.

## Remove

Stop the container and then destroy it. This deletes the container, its Aegis data and its keys, so take a backup first if you may want it back:

```sh
pct stop <id>
pct destroy <id>
```

Check the ID with `pct list` first. The script never removes an existing container on its own.
