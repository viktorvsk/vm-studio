//go:build !vm_studio_embedded_workers

package main

import "fmt"

func embeddedWorker(platform string) ([]byte, error) {
	return nil, fmt.Errorf("this binary has no worker for %s; build with ./build.sh", platform)
}
