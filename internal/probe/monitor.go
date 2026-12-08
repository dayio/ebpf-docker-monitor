package probe

import (
	"bytes"
	"ebpf-docker-monitor/internal/docker"
	"encoding/binary"
	"errors"
	"fmt"
	"log"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

type Monitor struct {
	objs       BpfObjects
	ingress    link.Link
	egress     link.Link
	tracepoint link.Link
	reader     *ringbuf.Reader
}

func (m *Monitor) Close() error {
	return errors.Join(
		m.reader.Close(),
		m.tracepoint.Close(),
		m.ingress.Close(),
		m.egress.Close(),
		m.objs.Close(),
	)
}

func (m *Monitor) SyncContainers(containers map[uint64]*docker.Container) error {
	for cgroupID := range containers {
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
	for cgroupID := range containers {

		var networkStats = BpfNetworkStats{}

		err := m.objs.ContainerNetworkStats.Lookup(cgroupID, &networkStats)

		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				continue // if the container is stopped or else
			}
			return fmt.Errorf("lookup network stats for %d: %w", cgroupID, err)
		}

		containers[cgroupID].SetNetworkMetrics(networkStats.RxBytes, networkStats.TxBytes)
	}

	return nil
}

func (m *Monitor) ReadFileEvents(containers map[uint64]*docker.Container, verbose bool) error {

	var fileEvents = BpfFileEvent{}

	for {
		record, err := m.reader.Read()

		if err != nil {
			if errors.Is(err, ringbuf.ErrClosed) {
				return nil // Normal shutdown during monitor.Close()
			}
			log.Printf("reading from ringbuf: %w", err)
			continue
		}

		if err := binary.Read(bytes.NewReader(record.RawSample), binary.LittleEndian, &fileEvents); err != nil {
			log.Printf("parsing event: %w", err)
			continue
		}

		comm := unix.ByteSliceToString(fileEvents.Command[:])
		filename := unix.ByteSliceToString(fileEvents.Filename[:])

		if container, ok := containers[fileEvents.CgroupId]; ok {
			container.IncrementFileCount()

			if verbose {
				log.Printf("[%s] (%s:%d) opened %s", container.Name, comm, fileEvents.Pid, filename)
			}
		}
	}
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

	tracepoint, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.HandleOpenat, nil)

	if err != nil {
		return nil, fmt.Errorf("failed to attach tracepoint syscalls: %v", err)
	}

	reader, err := ringbuf.NewReader(objs.FileEvents)

	if err != nil {
		return nil, fmt.Errorf("ringbuf reader creation error: %v", err)
	}

	return &Monitor{
		objs:       objs,
		ingress:    ingress,
		egress:     egress,
		tracepoint: tracepoint,
		reader:     reader,
	}, nil
}
