FROM golang:1.27-alpine AS builder

RUN apk add --no-cache \
    make \
    clang \
    llvm \
    libbpf-dev \
    linux-headers

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux make build

FROM alpine:latest

COPY --from=builder /app/bin/ebpf-docker-monitor /usr/local/bin/ebpf-docker-monitor

EXPOSE 9090

ENTRYPOINT ["/usr/local/bin/ebpf-docker-monitor"]