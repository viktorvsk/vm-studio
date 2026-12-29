//go:build vm_studio_embedded_workers

package main

import (
	"embed"
	"fmt"
)

//go:embed dist/workers/*
var workerBundle embed.FS

func embeddedWorker(platform string) ([]byte, error) {
	data, err := workerBundle.ReadFile("dist/workers/" + platform)
	if err != nil {
		return nil, fmt.Errorf("read embedded %s worker: %w", platform, err)
	}
	return data, nil
}
