# ebpf-docker-monitor

## Installation

### Dependencies

```
# Exemple sous Fedora / RHEL
sudo dnf install clang llvm bpftool golang

# Exemple sous Ubuntu / Debian
sudo apt-get install clang llvm bpftool golang
```
### Generating the vmlinux.h

```shell
cd bpf/headers
bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
```
