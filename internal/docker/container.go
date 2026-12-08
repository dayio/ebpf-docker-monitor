package docker

import (
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"syscall"
)

type Metrics struct {
	TxCount       uint64
	RxCount       uint64
	FileOpenCount uint64
}

type Container struct {
	mu       sync.RWMutex
	ID       string
	CgroupID uint64
	Name     string
	Metrics  Metrics
}

func (c *Container) SetNetworkMetrics(rx uint64, tx uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.Metrics.RxCount = rx
	c.Metrics.TxCount = tx
}

func (c *Container) IncrementFileCount() {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.Metrics.FileOpenCount++
}

func (c *Container) GetMetrics() Metrics {
	c.mu.RLock()
	defer c.mu.RUnlock()

	return c.Metrics
}

func (c *Container) PrintNetworkStats() {
	c.mu.RLock()
	defer c.mu.RUnlock()

	log.Printf("[%s] RX: %d B | TX: %d B", c.Name, c.Metrics.RxCount, c.Metrics.TxCount)
}

const cgroupDir = "/sys/fs/cgroup/system.slice"

func Discover() (map[uint64]*Container, error) {

	containerNames, err := fetchContainerNames()

	if err != nil {
		return nil, err
	}

	entries, err := os.ReadDir(cgroupDir)

	if err != nil {
		return nil, err
	}

	containers := make(map[uint64]*Container)

	for _, entry := range entries {

		if !isDockerCgroup(entry) {
			continue
		}

		containerID := parseContainerID(entry)

		inode, err := getInode(entry)

		if err != nil {
			return nil, err
		}

		containers[inode] = &Container{
			ID:       containerID,
			Name:     containerNames[containerID],
			CgroupID: inode,
		}
	}

	return containers, nil
}

func isDockerCgroup(entry os.DirEntry) bool {

	if !entry.IsDir() {
		return false
	}

	directoryName := entry.Name()

	if !strings.HasPrefix(directoryName, "docker-") {
		return false
	}

	if !strings.HasSuffix(directoryName, ".scope") {
		return false
	}

	return true
}

func parseContainerID(entry os.DirEntry) string {

	directoryName := entry.Name()

	containerID := strings.TrimPrefix(directoryName, "docker-")

	containerID = strings.TrimSuffix(containerID, ".scope")

	return containerID
}

func getInode(entry os.DirEntry) (uint64, error) {

	info, err := entry.Info()

	if err != nil {
		return 0, err
	}

	stat, ok := info.Sys().(*syscall.Stat_t)

	if !ok {
		return 0, fmt.Errorf("failed to get inode for %s", entry.Name())
	}

	return stat.Ino, nil
}
