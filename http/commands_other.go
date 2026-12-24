//go:build !unix

package fbhttp

import "os/exec"

func isolateCommand(*exec.Cmd) {}

func killCommand(cmd *exec.Cmd) { _ = cmd.Process.Kill() }

func waitCommand(cmd *exec.Cmd) error { return cmd.Wait() }
