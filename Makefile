.PHONY: generate build run clean

generate:
	go generate ./...

build: generate
	go build -o bin/ebpf-docker-monitor ./cmd/ebpf-docker-monitor

run: build
	sudo ./bin/ebpf-docker-monitor

clean:
	rm -rf bin/ internal/probe/bpf_bpf*