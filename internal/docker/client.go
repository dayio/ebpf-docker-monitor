package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"
)

type dockerContainer struct {
	ID    string   `json:"Id"`
	Names []string `json:"Names"`
}

func fetchContainerNames() (map[string]string, error) {

	client := newDockerClient("/var/run/docker.sock")

	response, err := client.Get("http://localhost/containers/json")

	if err != nil {
		return nil, err
	}

	defer func() {
		_ = response.Body.Close()
	}()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to get containers: %s", response.Status)
	}

	var containers []dockerContainer

	if err := json.NewDecoder(response.Body).Decode(&containers); err != nil {
		return nil, err
	}

	containerNames := make(map[string]string, len(containers))

	for _, container := range containers {

		if len(container.Names) == 0 {
			continue
		}

		containerNames[container.ID] = strings.TrimPrefix(container.Names[0], "/")
	}

	return containerNames, nil
}

func newDockerClient(socketPath string) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socketPath)
			},
		},
		Timeout: 30 * time.Second,
	}
}
