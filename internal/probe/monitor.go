package probe

import (
	"ebpf-docker-monitor/internal/docker"
	"errors"
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

type Monitor struct {
	objs    BpfObjects
	ingress link.Link
	egress  link.Link
}

func (m *Monitor) Close() error {
	return errors.Join(
		m.ingress.Close(),
		m.egress.Close(),
		m.objs.Close(),
	)
}

func (m *Monitor) SyncContainers(containers map[uint64]*docker.Container) error {
	for cgroupID, _ := range containers {
		if err := m.objs.TrackedCgroups.Put(cgroupID, uint8(1)); err != nil {
			return fmt.Errorf("track cgroup %d: %w", cgroupID, err)
		}

		if err := m.objs.ContainerNetworkStats.Put(cgroupID, BpfNetworkStats{}); err != nil {
			return fmt.Errorf("init network stats for %d: %w", cgroupID, err)
		}
	}

	return nil
}

func (m *Monitor) ReadNetworkStats(containers map[uint64]*docker.Container) error {
	for cgroupID, _ := range containers {

		var networkStats BpfNetworkStats = BpfNetworkStats{}

		err := m.objs.ContainerNetworkStats.Lookup(cgroupID, &networkStats)

		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue // if the container is stopped or else
			}
			return fmt.Errorf("lookup network stats for %d: %w", cgroupID, err)
		}

		containers[cgroupID].Metrics = docker.Metrics{
			RxCount: networkStats.RxBytes,
			TxCount: networkStats.TxBytes,
		}
	}

	return nil
}

func NewMonitor(cgroupPath string) (*Monitor, error) {

	// Remove memlock limit for kernels < 5.11
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock: %v", err)
	}

	// 1. Load embedded BPF spec
	spec, err := LoadBpf()
	if err != nil {
		return nil, fmt.Errorf("failed to load BPF spec: %v", err)
	}

	// 2. Load eBPF objects into the kernel
	var objs BpfObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {

		ve, _ := errors.AsType[*ebpf.VerifierError](err)

		fmt.Printf("%-10v\n", ve)

		return nil, fmt.Errorf("failed to load and assign BPF objects: %v", err)
	}

	ingress, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInetIngress,
		Program: objs.HandleIngress,
	})

	if err != nil {
		return nil, fmt.Errorf("failed to attach ingress cgroup: %v", err)
	}

	egress, err := link.AttachCgroup(link.CgroupOptions{
		Path:    cgroupPath,
		Attach:  ebpf.AttachCGroupInetEgress,
		Program: objs.HandleEgress,
	})

	if err != nil {
		return nil, fmt.Errorf("failed to attach egress cgroup: %v", err)
	}

	return &Monitor{
		objs:    objs,
		ingress: ingress,
		egress:  egress,
	}, nil
}
