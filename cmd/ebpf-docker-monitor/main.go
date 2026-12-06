package main

import (
	"ebpf-docker-monitor/internal/docker"
	"ebpf-docker-monitor/internal/probe"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {

	containers, err := docker.Discover()

	if err != nil {
		log.Fatal(err)
	}

	//for cgroupID, container := range containers {
	//	log.Printf("Container: %s (%s), Cgroup ID: %d", container.ID, container.Name, cgroupID)
	//}

	// Load the eBPF program
	monitor, err := probe.NewMonitor("/sys/fs/cgroup/system.slice")

	if err != nil {
		log.Fatal(err)
	}

	defer monitor.Close()

	err = monitor.SyncContainers(containers)

	if err != nil {
		log.Fatal(err)
	}

	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()

	stopper := make(chan os.Signal, 1)
	signal.Notify(stopper, os.Interrupt, syscall.SIGTERM)

	for {
		select {
		case <-ticker.C:

			fmt.Print("\033[H\033[2J") // Clear the shell

			if err := monitor.ReadNetworkStats(containers); err != nil {
				log.Printf("error reading network stats: %v", err)
				continue
			}

			for _, container := range containers {
				container.PrintNetworkStats()
			}

		case <-stopper:
			log.Println("Shutting down gracefully...")
			return
		}
	}
}
