package probe

//go:generate go tool bpf2go -no-strip -tags linux Bpf ../../bpf/monitor.bpf.c -- -I../../bpf/headers -Wno-missing-declarations
