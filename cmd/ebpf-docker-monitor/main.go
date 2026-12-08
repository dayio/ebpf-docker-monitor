package main

import (
	"context"
	"ebpf-docker-monitor/internal/docker"
	"ebpf-docker-monitor/internal/metrics"
	"ebpf-docker-monitor/internal/probe"
	"flag"
	"log"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func main() {
	verbose := flag.Bool("verbose", false, "Enable verbose console output for network stats and file open events")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	containers, err := docker.Discover()
	if err != nil {
		log.Fatalf("initial container discovery failed: %v", err)
	}

	monitor, err := probe.NewMonitor("/sys/fs/cgroup/system.slice")
	if err != nil {
		log.Fatalf("failed to initialize eBPF monitor: %v", err)
	}
	defer monitor.Close()

	if err := monitor.SyncContainers(containers); err != nil {
		log.Fatalf("initial eBPF sync failed: %v", err)
	}

	var mu sync.RWMutex

	go monitor.ReadFileEvents(containers, *verbose)
	srv := metrics.StartServer(":9090", containers)

	statsTicker := time.NewTicker(time.Second)
	defer statsTicker.Stop()

	discoveryTicker := time.NewTicker(5 * time.Second)
	defer discoveryTicker.Stop()

	log.Printf("eBPF Docker monitor started on :9090 (verbose=%v)", *verbose)

	for {
		select {
		case <-discoveryTicker.C:
			syncDockerState(monitor, containers, &mu)

		case <-statsTicker.C:
			mu.RLock()
			if err := monitor.ReadNetworkStats(containers); err != nil {
				log.Printf("error reading network stats: %v", err)
			}
			if *verbose {
				for _, c := range containers {
					c.PrintNetworkStats()
				}
			}
			mu.RUnlock()

		case <-ctx.Done():
			log.Println("Shutting down gracefully...")
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			if err := srv.Shutdown(shutdownCtx); err != nil {
				log.Printf("HTTP server shutdown error: %v", err)
			}
			return
		}
	}
}

func syncDockerState(monitor *probe.Monitor, current map[uint64]*docker.Container, mu *sync.RWMutex) {
	discovered, err := docker.Discover()
	if err != nil {
		log.Printf("error discovering containers: %v", err)
		return
	}

	mu.Lock()
	defer mu.Unlock()

	for cgroupID, c := range discovered {
		if _, exists := current[cgroupID]; !exists {
			current[cgroupID] = c
			log.Printf("Tracking new container: %s (cgroup_id=%d)", c.Name, cgroupID)
		}
	}

	for cgroupID, c := range current {
		if _, exists := discovered[cgroupID]; !exists {
			log.Printf("Untracking removed container: %s (cgroup_id=%d)", c.Name, cgroupID)
			delete(current, cgroupID)
		}
	}

	if err := monitor.SyncContainers(current); err != nil {
		log.Printf("error syncing eBPF map: %v", err)
	}
}
