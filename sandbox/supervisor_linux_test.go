package sandbox

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Regression for GHSA-hc8f-m8g5-8362: before Linux 6.12, a command was able to
// stop the server with a signal. This tests the replacement for what Landlock
// does since then.
func TestSupervisorRestrictsSignals(t *testing.T) {
	home := t.TempDir()
	s := &supervisor{home: home}

	// start returns a process with a group of its own, or that of another one.
	start := func(group int, env ...string) int {
		t.Helper()
		cmd := exec.Command("sleep", "60")
		cmd.Env = env
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pgid: group}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
		return cmd.Process.Pid
	}
	own := start(0, "A=1", "HOME="+home, "B=2")
	child := start(own, "HOME="+home)
	mixed := start(0, "HOME="+home)
	foreign := start(mixed, "HOME="+home+"2", "X=HOME="+home)
	empty := start(0)
	ended := exec.Command("true")
	if err := ended.Run(); err != nil {
		t.Fatal(err)
	}

	kill := func(sender, process int) error {
		var signal uint64 // which only checks whether it is possible
		return s.handle(&notification{pid: uint32(sender), call: unix.SYS_KILL, args: [6]uint64{uint64(process), signal}})
	}
	for name, tc := range map[string]struct {
		process int
		want    error
	}{
		"own process":          {child, errContinue},
		"own group":            {-own, nil},
		"group of the sender":  {0, nil},
		"server":               {os.Getpid(), unix.EPERM},
		"group of the server":  {-unix.Getpgrp(), unix.EPERM},
		"other command":        {foreign, unix.EPERM},
		"group with another":   {-mixed, unix.EPERM},
		"without environment":  {empty, unix.EPERM},
		"init":                 {1, unix.EPERM},
		"process that is gone": {ended.Process.Pid, unix.ESRCH},
		"group that is gone":   {-ended.Process.Pid, unix.ESRCH},
		"all processes":        {-1, unix.EPERM},
	} {
		if err := kill(own, tc.process); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if err := kill(foreign, 0); !errors.Is(err, unix.EPERM) {
		t.Errorf("group that the sender has joined: %v, want %v", err, unix.EPERM)
	}
	for _, call := range signalCalls {
		n := notification{pid: uint32(own), call: int32(call), args: [6]uint64{uint64(os.Getpid()), uint64(os.Getpid())}}
		if err := s.handle(&n); !errors.Is(err, unix.EPERM) {
			t.Errorf("system call %d: %v, want %v", call, err, unix.EPERM)
		}
	}

	// All of the group get the signal, and nobody else.
	if err := s.signalGroup(own, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for _, process := range []int{own, child} {
		for p, _ := readProcess(process); p.state != "Z"; p, _ = readProcess(process) {
			if time.Now().After(deadline) {
				t.Fatalf("process %d has not been killed", process)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if p, err := readProcess(mixed); err != nil || p.state == "Z" {
		t.Errorf("another process has been killed: %q, %v", p.state, err)
	}
}
