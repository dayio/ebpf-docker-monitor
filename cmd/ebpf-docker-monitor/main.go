package main

import (
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"

	"ebpf-docker-monitor/internal/probe"
)

func main() {
	// Remove memlock limit for kernels < 5.11
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatalf("Failed to remove memlock: %v", err)
	}

	// 1. Load embedded BPF spec
	spec, err := probe.LoadBpf()
	if err != nil {
		log.Fatalf("Failed to load BPF spec: %v", err)
	}

	// 2. Global variables configuration
	if err := spec.Variables["my_pid"].Set(int32(os.Getpid())); err != nil {
		log.Fatalf("Failed to set my_pid: %v", err)
	}

	// 3. Load eBPF objects into the kernel
	var objs probe.BpfObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		log.Fatalf("Failed to load and assign BPF objects: %v", err)
	}
	defer objs.Close()

	// 4. Hook to the sys_enter_write tracepoint
	tp, err := link.Tracepoint("syscalls", "sys_enter_write", objs.HandleTp, nil)
	if err != nil {
		log.Fatalf("Failed to attach tracepoint: %v", err)
	}
	defer tp.Close()

	log.Printf("eBPF monitoring active (filtered PID: %d). Waiting for events (Ctrl+C to quit)...", os.Getpid())

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)
	<-stopper

	log.Println("Shutting down gracefully...")
}
