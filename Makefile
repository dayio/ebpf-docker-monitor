.PHONY: generate build run clean

generate:
	go generate ./...

build: generate
	go build -o bin/ebpf-docker-monitor ./cmd/ebpf-docker-monitor

run: build
	sudo ./bin/ebpf-docker-monitor

run-verbose: build
	sudo ./bin/ebpf-docker-monitor -verbose

clean:
	rm -rf bin/ internal/probe/bpf_bpf*