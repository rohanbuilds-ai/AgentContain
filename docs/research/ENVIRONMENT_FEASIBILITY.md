# Environment Feasibility Assessment

**Date Examined:** 2026-12-02  
**Mode:** Strictly read-only inspection (no packages installed, no Docker/WSL/VirtualBox configs modified, no elevated permissions requested, no privileged containers started).

---

## 1. Verified Host Hardware & Windows 11 Environment

All items below were directly observed via PowerShell (`Get-CimInstance`, `Get-Volume`, `systeminfo`, tool version checks):

| Component | Observed Value | Notes / Feasibility Impact |
|---|---|---|
| **Operating System** | Microsoft Windows 11 Home Single Language (`10.0.26300`, Build `26300`, 64-bit) | Home edition lacks Hyper-V management GUI, though Windows hypervisor platform is active |
| **CPU** | 12th Gen Intel Core i5-1235U (10 cores, 12 logical processors, `x64`) | Sufficient for multi-container local testing and proxy workloads |
| **CPU Virtualization / Hypervisor** | `HypervisorPresent: True`; `systeminfo` reports *"A hypervisor has been detected. Features required for Hyper-V will not be displayed."* `Win32_Processor.VirtualizationFirmwareEnabled` reported `False` | Common artifact when a hypervisor (WSL2/VBS/Hyper-V) is already active, or VT-x/BIOS state needs checking inside firmware. Needs guest check to confirm nested virtualization |
| **System RAM** | `15.68 GiB` (`16,831,815,680` bytes) | Viable for lightweight containers/processes; tight for heavy multi-VM or Kubernetes clusters |
| **GPUs** | NVIDIA GeForce MX550 (2 GB VRAM) + Intel Iris Xe Graphics | Not required for runtime containment (no local LLM inference needed when using deterministic mock/synthetic workloads) |
| **Storage** | `C:` 158.05 GB free / 299.14 GB<br>`D:` 20.46 GB free / 88.00 GB<br>`E:` 81.82 GB free / 88.00 GB | Workspace resides on `E:\GitHub Projects\AgentContain` (~81.82 GB free) |
| **Git** | `2.51.2.windows.1` (`E:\rohan\Git\cmd\git.exe`) | Ready |
| **Python / uv** | `Python 3.13.7`, `uv 0.13.0` | Ready on Windows host |
| **GitHub CLI (`gh`)** | `2.103.0` | Ready |

---

## 2. Container, WSL2 & VM Tooling Status (Verified)

| Subsystem | Observed Status | Evidence |
|---|---|---|
| **Docker Desktop / CLI** | **NOT INSTALLED / NOT ACCESSIBLE** | `Get-Command docker` failed (`NOT FOUND`); `C:\Program Files\Docker\Docker\Docker Desktop.exe` does not exist; no `docker` services or uninstall registry entries found |
| **WSL2** | **CLI/Kernel present, NO DISTRO INSTALLED** | `wsl --version`: WSL `3.0.5.0`, Kernel `6.18.58.1-1`, WSLg `1.0.79`. `wsl --status`: *"Default Version: 2. WSL1 is not supported with your current machine configuration... Windows Subsystem for Linux has no installed distributions."* |
| **Oracle VirtualBox** | **INSTALLED (`7.2.8r173730`)** | `C:\Program Files\Oracle\VirtualBox\VBoxManage.exe` present; 0 extension packs |
| **VM 1 (`PES1UG25AM315`)** | **Provisioned, currently `poweroff`** | `ostype="Ubuntu 25.04 (Plucky Puffin) (64-bit)"`, `memory=4096` MB (4 GB), `cpus=2`, `hwvirtex="on"`, `vtxvpid="on"`, `nested-hw-virt="off"`, disk `C:\Users\hp\VirtualBox VMs\PES1UG25AM315\Ubuntu-Server.vdi`, NIC1 `natnetwork` |
| **VM 2 (`kali-linux-2026.1-virtualbox-amd64`)** | **Provisioned, currently `poweroff`** | Registered in VirtualBox |

---

## 3. Unverified Linux Subsystem Capabilities

Because the Ubuntu Server VM (`PES1UG25AM315`) is powered off and WSL2 has no installed Linux distribution, the following Linux-internal capabilities are **UNVERIFIED**:

1. Exact guest kernel version and `CONFIG_*` flags inside `PES1UG25AM315` (and whether Linux namespaces `user`, `net`, `pid`, `mnt`, `ipc`, `uts`, `cgroup` are unrestricted).
2. `cgroup` hierarchy mode (`cgroup2` unified vs legacy `cgroup v1`) and delegated unprivileged user cgroup controllers.
3. AppArmor status and `kernel.apparmor_restrict_unprivileged_userns` sysctl value (critical on Ubuntu 24.04+/25.04 for `bwrap`, `nsjail`, and rootless Docker).
4. Seccomp availability, `SECCOMP_RET_USER_NOTIF` / `SECCOMP_IOCTL_NOTIF_ADDFD` support, and Landlock LSM ABI version (ABI >= 3 required by OpenShell).
5. Whether Docker Engine, Podman, `bwrap`, `nsjail`, or gVisor `runsc` are installed inside `PES1UG25AM315`.
6. Actual `/dev/kvm` availability and nested virtualization feasibility inside either VirtualBox or WSL2.
7. Empirical feasibility of running gVisor `runsc --platform=systrap` inside `PES1UG25AM315` or WSL2.

### Manual Verification Commands for the Developer

Run the following read-only commands inside the Ubuntu Server VM (`PES1UG25AM315`) after booting it (or inside a newly installed WSL2 Ubuntu distro):

```bash
# 1. OS, Kernel, CPU, RAM, Disk
uname -a
cat /etc/os-release
nproc && free -h && df -h

# 2. Virtualization & /dev/kvm check
ls -l /dev/kvm 2>/dev/null || echo "/dev/kvm NOT PRESENT"
lscpu | grep -iE "virtualization|hypervisor|model name"

# 3. Namespaces, AppArmor userns restriction, Landlock & Seccomp
sysctl kernel.unprivileged_userns_clone 2>/dev/null
sysctl kernel.apparmor_restrict_unprivileged_userns 2>/dev/null
cat /sys/kernel/security/lsm 2>/dev/null
grep -E "SECCOMP|LANDLOCK|USER_NS" /boot/config-$(uname -r) 2>/dev/null || zcat /proc/config.gz 2>/dev/null | grep -E "SECCOMP|LANDLOCK|USER_NS"

# 4. Cgroup version & delegation
stat -fc %T /sys/fs/cgroup/
cat /sys/fs/cgroup/cgroup.controllers 2>/dev/null

# 5. Installed runtimes & tools
for bin in docker docker-compose podman bwrap nsjail runsc python3 uv git; do
  command -v "$bin" && "$bin" --version 2>&1 | head -n1 || echo "$bin: NOT INSTALLED"
done
docker info --format '{{.SecurityOptions}} {{.CgroupDriver}} {{.Rootless}}' 2>/dev/null
```

---

## 4. Feasibility Analysis: gVisor, Firecracker, Kata & OpenShell on This Hardware

| Technology | Feasibility on Current Hardware | Evidence & Reasoning |
|---|---|---|
| **Firecracker / Kata Containers / E2B Embed / OpenSandbox FastSandbox / OpenShell MicroVM (`libkrun`)** | **Low / Blocked in VirtualBox VM (`PES1UG25AM315`)** | `PES1UG25AM315` explicitly has `nested-hw-virt="off"`. Furthermore, Windows 11 Home has `HypervisorPresent: True`; running VirtualBox alongside Windows Hypervisor Platform often prevents nested VT-x pass-through or severely degrades it. Without `/dev/kvm`, KVM-based microVMs cannot execute. |
| **gVisor (`runsc`) via `--platform=systrap`** | **High (Recommended strong-isolation backend)** | Official gVisor documentation confirms `systrap` uses `seccomp` (`SECCOMP_RET_TRAP`) and signals in user space without `/dev/kvm`, making it the default platform inside VMs and cloud instances lacking nested virtualization. Needs verification inside `PES1UG25AM315` or WSL2. |
| **Docker Engine (Standard or Rootless) + `nftables`/network namespaces** | **High** | Works in either Ubuntu Server VM or WSL2. Note: On Ubuntu 25.04 (`PES1UG25AM315`), Rootless Docker, `bwrap`, and `nsjail` may hit `kernel.apparmor_restrict_unprivileged_userns=1` unless AppArmor profiles are configured. |
| **Bubblewrap (`bwrap`) & NsJail** | **High (on Linux VM or WSL2)** | Requires only Linux namespaces and seccomp (no `/dev/kvm`). Ubuntu 25.04 ships an AppArmor profile for packaged `bwrap`; custom binaries/`nsjail` may need a local AppArmor profile. |
| **NVIDIA OpenShell (Docker driver)** | **Moderate-to-High (in WSL2 or Ubuntu VM)** | OpenShell's Docker compute driver requires Docker >= 28.0 and Linux kernel >= 6.2 with Landlock ABI >= 3 + `SECCOMP_IOCTL_NOTIF_ADDFD`. WSL2 kernel `6.18.58.1-1` and Ubuntu 25.04 both exceed 6.2, though active probe (`openshell` startup) must verify `SECCOMP_IOCTL_NOTIF_ADDFD` and task-memory access. Native Windows OpenShell (`windows` branch / MXC) explicitly states it is *"not a production-qualified security boundary"*. |

---

## 5. Development Target Comparison & Primary Selection

| Criterion | Windows Docker Desktop (Not Installed) | WSL2 (Kernel `6.18.58.1-1`, No Distro Yet) | Ubuntu Server VM (`PES1UG25AM315`, Ubuntu 25.04) |
|---|---|---|---|
| **Current Readiness** | Not installed | WSL2 kernel installed; requires `wsl --install -d Ubuntu-24.04` | Already provisioned on disk (`Ubuntu-Server.vdi`), currently `poweroff` |
| **Host Isolation** | Runs inside managed WSL2 utility VM; binds Windows host paths easily | Moderate: `/mnt/c` auto-mounted by default (exposes Windows files unless disabled); shares single WSL2 VM across distros | **Strongest dev boundary:** separate virtual disk and NAT network; safe for testing escape/containment probes without touching Windows host |
| **Kernel Fidelity (`cgroups`, `nftables`, AppArmor, Landlock)** | Obscured by Docker Desktop VM layer; harder to inspect/test `bwrap`, `nsjail`, or host `nftables` | Good kernel (`6.18.58.1-1`) with systemd support, but custom WSL2 kernel config differs slightly from standard Ubuntu server | **Full standard Ubuntu 25.04 server kernel**, systemd, AppArmor, cgroup v2, `nftables` |
| **Resource Overhead (16 GB RAM Host)** | Heavy (~2–4 GB reserved by Docker Desktop + WSL2) | **Lowest overhead** (dynamic memory allocation on Hyper-V) | Fixed 4 GB RAM / 2 vCPUs currently allocated (tight for large multi-container stacks; expandable to 6 GB if needed) |
| **Hardware/Nested Virt (`KVM`)** | Not exposed for Firecracker inside Docker Desktop | Unverified on this Windows 11 Home build (WSL2 nested virt typically requires Win11 + specific `.wslconfig` + AMD/Intel support) | `nested-hw-virt="off"` (and VirtualBox over Hyper-V typically blocks nested VT-x) |

### Selection Decision

1. **Primary Development Target: Ubuntu Server Linux inside `PES1UG25AM315` (VirtualBox) for security/isolation verification, with WSL2 (Ubuntu 24.04 LTS) as an optional higher-speed secondary target if VirtualBox-over-Hyper-V performance proves sluggish.**
   - **Why `PES1UG25AM315` first:** It already exists on the machine, provides a clean Ubuntu 25.04 Server environment completely separated from Windows host files/credentials, and lets us test real Linux namespaces, `bwrap`, `nftables`, Docker Engine, and gVisor `runsc --platform=systrap` safely.
   - **Why NOT Windows Native / Docker Desktop:** Docker Desktop is not installed, hides Linux kernel primitives behind a desktop abstraction, and native Windows containment (e.g., OpenShell MXC or `srt` Windows user-account/WFP mode) is explicitly documented by upstream maintainers as weaker or immature compared to Linux.
   - **Actionable Gate:** Boot `PES1UG25AM315` and run the read-only verification script in Section 3 before writing any Phase 1 code.
