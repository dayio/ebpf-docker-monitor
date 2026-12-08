package metrics

import (
	"ebpf-docker-monitor/internal/docker"
	"errors"
	"fmt"
	"log"
	"net/http"
)

func StartServer(addr string, containers map[uint64]*docker.Container) *http.Server {

	mux := http.NewServeMux()

	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {

		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

		fmt.Fprintln(w, "# HELP ebpf_container_rx_bytes Total received bytes per container")
		fmt.Fprintln(w, "# TYPE ebpf_container_rx_bytes counter")
		for _, c := range containers {
			m := c.GetMetrics()
			fmt.Fprintf(w, "ebpf_container_rx_bytes{container=%q,cgroup_id=\"%d\"} %d\n", c.Name, c.CgroupID, m.RxCount)
		}

		fmt.Fprintln(w, "# HELP ebpf_container_tx_bytes Total transmitted bytes per container")
		fmt.Fprintln(w, "# TYPE ebpf_container_tx_bytes counter")
		for _, c := range containers {
			m := c.GetMetrics()
			fmt.Fprintf(w, "ebpf_container_tx_bytes{container=%q,cgroup_id=\"%d\"} %d\n", c.Name, c.CgroupID, m.TxCount)
		}

		fmt.Fprintln(w, "# HELP ebpf_container_file_opens_total Total openat syscalls per container")
		fmt.Fprintln(w, "# TYPE ebpf_container_file_opens_total counter")
		for _, c := range containers {
			m := c.GetMetrics()
			fmt.Fprintf(w, "ebpf_container_file_opens_total{container=%q,cgroup_id=\"%d\"} %d\n", c.Name, c.CgroupID, m.FileOpenCount)
		}
	})

	srv := &http.Server{
		Addr:    addr,
		Handler: mux,
	}

	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("metrics server error: %v", err)
		}
	}()

	return srv
}
