package docker

import (
	"fmt"
	"log"
	"os"
	"strings"
	"syscall"
)

type Metrics struct {
	TxCount uint64
	RxCount uint64
}

type Trace struct {
	Data string
}

type Container struct {
	ID       string
	CgroupID uint64
	Name     string
	Metrics  Metrics
	Traces   []Trace
}

func (c *Container) PrintNetworkStats() {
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
