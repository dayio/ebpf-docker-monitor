package main

import (
	"ebpf-docker-monitor/internal/docker"
	"log"
)

func main() {
	discover, err := docker.Discover()

	if err != nil {
		log.Fatal(err)
	}

	for cgroupID, container := range discover {
		log.Printf("Container: %s (%s), Cgroup ID: %d", container.ID, container.Name, cgroupID)
	}
}
