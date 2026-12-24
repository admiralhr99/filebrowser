//go:build !linux

package sandbox

import "os/exec"

// Supported returns an error if commands cannot be confined.
func Supported() error {
	return ErrUnavailable
}

// Command returns ErrUnavailable, as there is no implementation for this system.
func Command(Options, string, ...string) (*exec.Cmd, func(), error) {
	return nil, nil, ErrUnavailable
}
