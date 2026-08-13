package monitor

import (
	"os"
	"testing"

	"github.com/shirou/gopsutil/v4/process"
)

func TestCheckProcessSafe_ProtectedPID(t *testing.T) {
	tests := []struct {
		name    string
		pid     int32
		wantErr bool
	}{
		{"PID 1 (init/systemd) is protected", 1, true},
		{"PID 2 (kthreadd) is protected", 2, true},
		{"PID 0 (swapper) is protected", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := process.NewProcess(tt.pid)
			if err != nil {
				t.Skipf("cannot create process for PID %d: %v", tt.pid, err)
			}
			err = checkProcessSafe(p)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkProcessSafe(PID %d) = %v, wantErr %v", tt.pid, err, tt.wantErr)
			}
		})
	}
}

func TestCheckProcessSafe_SelfPIDProtected(t *testing.T) {
	p, err := process.NewProcess(int32(os.Getpid()))
	if err != nil {
		t.Fatalf("cannot inspect test process: %v", err)
	}
	if err := checkProcessSafe(p); err == nil {
		t.Fatalf("checkProcessSafe(self PID %d) should refuse the process", p.Pid)
	}
}

func TestCheckProcessSafe_ProtectedName(t *testing.T) {
	tests := []struct {
		name    string
		pid     int32
		wantErr bool
	}{
		{"process named systemd should be protected", 1, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := process.NewProcess(tt.pid)
			if err != nil {
				t.Skipf("cannot create process for PID %d: %v", tt.pid, err)
			}
			procName, _ := p.Name()
			if procName == "" {
				t.Skipf("PID %d has no name, skipping", tt.pid)
			}
			err = checkProcessSafe(p)
			if (err != nil) != tt.wantErr {
				t.Errorf("checkProcessSafe(PID %d, name=%q) = %v, wantErr %v",
					tt.pid, procName, err, tt.wantErr)
			}
		})
	}
}
