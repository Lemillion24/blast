// Package monitor collecte les métriques système via /proc et gopsutil.
// Il abstrait les différences Linux/Windows pour permettre le portage futur.
package monitor

import (
	"errors"
	"fmt"
	"os"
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
	return CollectWithOptions("/", 15)
}

// CollectWithOptions collecte les métriques en respectant la configuration runtime.
func CollectWithOptions(diskPath string, topN int) (SystemStats, error) {
	stats := SystemStats{}
	var collectionErrors []error
	if diskPath == "" {
		diskPath = "/"
	}
	if topN <= 0 {
		topN = 15
	}
	if topN > 100 {
		topN = 100
	}

	// CPU global (moyenne sur tous les cœurs)
	cpuPcts, err := cpu.Percent(0, false)
	if err == nil && len(cpuPcts) > 0 {
		stats.CPUPercent = cpuPcts[0]
	} else if err != nil {
		collectionErrors = append(collectionErrors, fmt.Errorf("collect CPU: %w", err))
	} else {
		collectionErrors = append(collectionErrors, fmt.Errorf("collect CPU: no samples"))
	}

	// Mémoire RAM
	vmStat, err := mem.VirtualMemory()
	if err == nil {
		stats.MemUsed = vmStat.Used
		stats.MemTotal = vmStat.Total
	} else {
		collectionErrors = append(collectionErrors, fmt.Errorf("collect memory: %w", err))
	}

	// Disque (partition racine)
	diskStat, err := disk.Usage(diskPath)
	if err == nil {
		stats.DiskUsed = diskStat.Used
		stats.DiskTotal = diskStat.Total
	} else {
		collectionErrors = append(collectionErrors, fmt.Errorf("collect disk %s: %w", diskPath, err))
	}

	// Top processus par CPU
	stats.TopProcesses, err = topProcesses(topN)
	if err != nil {
		collectionErrors = append(collectionErrors, fmt.Errorf("collect processes: %w", err))
	}

	return stats, errors.Join(collectionErrors...)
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
		rss := uint64(0)
		if memInfo != nil {
			rss = memInfo.RSS
		}

		infos = append(infos, ProcessInfo{
			PID:        p.Pid,
			Name:       name,
			CPUPercent: cpuPct,
			MemRSS:     rss,
		})
	}

	// Tri par CPU décroissant — O(n log n)
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].CPUPercent > infos[j].CPUPercent
	})

	if n > len(infos) {
		n = len(infos)
	}
	infos = infos[:n]
	// Les métadonnées coûteuses ne sont récupérées que pour les processus retenus.
	for i := range infos {
		p, err := process.NewProcess(infos[i].PID)
		if err != nil {
			continue
		}
		infos[i].Username, _ = p.Username()
		status, _ := p.Status()
		infos[i].Status = "?"
		if len(status) > 0 {
			infos[i].Status = status[0]
		}
	}
	return infos, nil
}

// protectedPIDs sont des PID système critiques qui ne doivent jamais être kill/suspend.
var protectedPIDs = map[int32]bool{
	1:  true, // init/systemd
	2:  true, // kthreadd
	0:  true, // swapper
	-1: true, // invalid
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
	if pid == int32(os.Getpid()) || pid == int32(os.Getppid()) {
		return fmt.Errorf("kill/suspend refused: PID %d belongs to BLAST or its parent", pid)
	}
	name, err := p.Name()
	if err != nil {
		return fmt.Errorf("kill/suspend refused: inspect process %d name: %w", pid, err)
	}
	if protectedProcessNames[name] {
		return fmt.Errorf("kill/suspend refused: process %q is protected", name)
	}
	uids, err := p.Uids()
	if err != nil {
		return fmt.Errorf("kill/suspend refused: inspect process %d owner: %w", pid, err)
	}
	for _, uid := range uids {
		if uid == 0 {
			return fmt.Errorf("kill/suspend refused: root process %q is protected", name)
		}
	}
	return nil
}

// KillProcess envoie SIGKILL au processus identifié par son PID.
// Vérifie que le processus n'est pas un processus système protégé.
func KillProcess(pid int32) error {
	return controlProcess(pid, false)
}

// SuspendProcess envoie SIGSTOP pour mettre en pause (quarantaine) un processus.
// Vérifie que le processus n'est pas un processus système protégé.
func SuspendProcess(pid int32) error {
	return controlProcess(pid, true)
}
