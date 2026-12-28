//go:build linux

package monitor

import (
	"fmt"

	"github.com/shirou/gopsutil/v4/process"
	"golang.org/x/sys/unix"
)

// controlProcess opens a pidfd before inspecting the process. The descriptor
// remains tied to that exact process even if its numeric PID is later reused.
func controlProcess(pid int32, suspend bool) error {
	if pid <= 2 {
		return fmt.Errorf("kill/suspend refused: PID %d is a protected system process", pid)
	}
	pidfd, err := unix.PidfdOpen(int(pid), 0)
	if err != nil {
		return fmt.Errorf("refuse unsafe process control without pidfd for PID %d: %w", pid, err)
	}
	defer func() { _ = unix.Close(pidfd) }()

	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("inspect process %d: %w", pid, err)
	}
	if err := checkProcessSafe(p); err != nil {
		return err
	}

	signal := unix.SIGKILL
	action := "kill"
	if suspend {
		signal = unix.SIGSTOP
		action = "suspend"
	}
	if err := unix.PidfdSendSignal(pidfd, signal, nil, 0); err != nil {
		return fmt.Errorf("%s process %d: %w", action, pid, err)
	}
	return nil
}
