// Package monitor collecte les métriques système via /proc et gopsutil.
// Il abstrait les différences Linux/Windows pour permettre le portage futur.
package monitor

import (
	"fmt"
	"sort"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/process"
)

// SystemStats regroupe toutes les métriques collectées en un instant T.
type SystemStats struct {
	CPUPercent   float64
	MemUsed      uint64 // bytes
	MemTotal     uint64 // bytes
	DiskUsed     uint64 // bytes
	DiskTotal    uint64 // bytes
	TopProcesses []ProcessInfo
}

// ProcessInfo décrit un processus en cours d'exécution.
type ProcessInfo struct {
	PID        int32
	Name       string
	CPUPercent float64
	MemRSS     uint64 // bytes
	Username   string
	Status     string
}

// Collect effectue une collecte complète des métriques système.
// C'est la fonction centrale appelée à chaque tick du TUI.
func Collect() (SystemStats, error) {
	stats := SystemStats{}

	// CPU global (moyenne sur tous les cœurs)
	cpuPcts, err := cpu.Percent(0, false)
	if err == nil && len(cpuPcts) > 0 {
		stats.CPUPercent = cpuPcts[0]
	}

	// Mémoire RAM
	vmStat, err := mem.VirtualMemory()
	if err == nil {
		stats.MemUsed = vmStat.Used
		stats.MemTotal = vmStat.Total
	}

	// Disque (partition racine)
	diskStat, err := disk.Usage("/")
	if err == nil {
		stats.DiskUsed = diskStat.Used
		stats.DiskTotal = diskStat.Total
	}

	// Top processus par CPU
	stats.TopProcesses, _ = topProcesses(15)

	return stats, nil
}

// topProcesses retourne les N processus les plus gourmands en CPU.
func topProcesses(n int) ([]ProcessInfo, error) {
	procs, err := process.Processes()
	if err != nil {
		return nil, err
	}

	var infos []ProcessInfo
	for _, p := range procs {
		name, _ := p.Name()
		cpuPct, _ := p.CPUPercent()
		memInfo, _ := p.MemoryInfo()
		user, _ := p.Username()
		statusSlice, _ := p.Status()

		rss := uint64(0)
		if memInfo != nil {
			rss = memInfo.RSS
		}

		statusStr := "?"
		if len(statusSlice) > 0 {
			statusStr = statusSlice[0]
		}

		infos = append(infos, ProcessInfo{
			PID:        p.Pid,
			Name:       name,
			CPUPercent: cpuPct,
			MemRSS:     rss,
			Username:   user,
			Status:     statusStr,
		})
	}

	// Tri par CPU décroissant — O(n log n)
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].CPUPercent > infos[j].CPUPercent
	})

	if n > len(infos) {
		n = len(infos)
	}
	return infos[:n], nil
}

// protectedPIDs sont des PID système critiques qui ne doivent jamais être kill/suspend.
var protectedPIDs = map[int32]bool{
	1:   true, // init/systemd
	2:   true, // kthreadd
	0:   true, // swapper
	-1:  true, // invalid
}

// protectedProcessNames sont des processus système protégés par nom.
var protectedProcessNames = map[string]bool{
	"systemd": true, "init": true, "kthreadd": true,
	"kernel": true, "kworker": true, "ksoftirqd": true,
}

// checkProcessSafe vérifie qu'un PID n'est pas un processus système critique.
func checkProcessSafe(p *process.Process) error {
	pid := p.Pid
	if protectedPIDs[pid] {
		return fmt.Errorf("kill/suspend refused: PID %d is a protected system process", pid)
	}
	name, _ := p.Name()
	if protectedProcessNames[name] {
		return fmt.Errorf("kill/suspend refused: process %q is protected", name)
	}
	uids, _ := p.Uids()
	if len(uids) > 0 && uids[0] == 0 {
		// Processus root — double vérification
		if protectedProcessNames[name] {
			return fmt.Errorf("kill/suspend refused: root process %q is protected", name)
		}
	}
	return nil
}

// KillProcess envoie SIGKILL au processus identifié par son PID.
// Vérifie que le processus n'est pas un processus système protégé.
func KillProcess(pid int32) error {
	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("kill process %d: creation: %w", pid, err)
	}
	if err := checkProcessSafe(p); err != nil {
		return err
	}
	if err := p.Kill(); err != nil {
		return fmt.Errorf("kill process %d: kill: %w", pid, err)
	}
	return nil
}

// SuspendProcess envoie SIGSTOP pour mettre en pause (quarantaine) un processus.
// Vérifie que le processus n'est pas un processus système protégé.
func SuspendProcess(pid int32) error {
	p, err := process.NewProcess(pid)
	if err != nil {
		return fmt.Errorf("suspend process %d: creation: %w", pid, err)
	}
	if err := checkProcessSafe(p); err != nil {
		return err
	}
	if err := p.Suspend(); err != nil {
		return fmt.Errorf("suspend process %d: suspend: %w", pid, err)
	}
	return nil
}
