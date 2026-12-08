# ebpf-docker-monitor

## Installation

### Prerequisites

Make sure you are running a Linux kernel (5.8+) with **BTF** (`/sys/kernel/btf/vmlinux`) and **cgroup v2** (`/sys/fs/cgroup`) enabled.

Install the required toolchain to compile the eBPF C programs and the Go agent:

### Dependencies

```bash
# Ubuntu / Debian
sudo apt-get update && sudo apt-get install -y clang llvm bpftool libbpf-dev make golang

# Fedora / RHEL
sudo dnf install -y clang llvm bpftool libbpf-devel make golang
```

### 1. Generate `vmlinux.h`

Dump the host kernel BTF types into a single header file for CO-RE (Compile Once – Run Everywhere) support:

```bash
mkdir -p bpf/headers
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/headers/vmlinux.h
```

### 2. Run locally

Use the `Makefile` to compile the eBPF bytecode (`bpf2go`), build the Go binary, and start the monitor:

```bash
make run # without console output
make run-verbose # with console output
```

Raw Prometheus metrics are now exposed at `http://localhost:9090/metrics` but you can pull the commit `ed1ce597` before the web server to have console output.

### 3. Run Prometheus and Grafana

To visualize the metric on a Grafana dashboard:

```bash
docker compose up --build
```

* **Prometheus:** `http://localhost:9091`
* **Grafana:** `http://localhost:3000` (login: `admin` / `admin`)
  
Now do things with you docker container and the stats should appear [here](http://localhost:3000/d/ebpf-docker-v1/ebpf-docker-containers-monitor?from=now-5m&to=now&timezone=browser&refresh=5s)