# ebpf-nettop

a live, htop-style network monitor built with ebpf, c, and go. it hooks directly into the linux kernel to track how many bytes each process is sending over the network in real-time.

## how it works

this project is split into two parts:
1. **kernel space (c):** an ebpf kprobe safely hooks into the `tcp_sendmsg` kernel function. it extracts the process id (pid) and the size of the network packet, then atomically adds it to a shared bpf hash map.
2. **user space (go):** a go application (powered by `cilium/ebpf`) compiles and injects the ebpf bytecode, reads the shared memory maps every second, resolves pids to process names, and renders a live terminal ui.

## build and run

this requires a linux environment (ubuntu/wsl2) with `clang`, `llvm`, and `libbpf-dev` installed.

```bash
# compile the c code into ebpf bytecode
go generate

# build the go user-space loader
go build -o ebpf-nettop

# run the monitor (requires root to attach the ebpf probe)
sudo ./ebpf-nettop
```

## tech stack
* **c** for the kernel probe
* **go** for the user-space loader and tui
* **cilium/ebpf** for the toolchain and go bindings