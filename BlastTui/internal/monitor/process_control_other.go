//go:build !linux

package monitor

import (
	"fmt"

	"github.com/shirou/gopsutil/v4/process"
)

// Non-Linux platforms do not expose pidfd. Double-checking the creation time
// narrows the PID-reuse window while preserving portability.
func controlProcess(pid int32, suspend bool) error {
	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("inspect process %d: %w", pid, err)
	}
	createdAt, err := p.CreateTime()
	if err != nil {
		return fmt.Errorf("inspect process %d identity: %w", pid, err)
	}
	if err := checkProcessSafe(p); err != nil {
		return err
	}
	confirmation, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("confirm process %d identity: %w", pid, err)
	}
	confirmedCreatedAt, err := confirmation.CreateTime()
	if err != nil || confirmedCreatedAt != createdAt {
		return fmt.Errorf("kill/suspend refused: PID %d changed during validation", pid)
	}
	if suspend {
		err = confirmation.Suspend()
	} else {
		err = confirmation.Kill()
	}
	if err != nil {
		return fmt.Errorf("control process %d: %w", pid, err)
	}
	return nil
}
