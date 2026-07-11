# Opencode Evolution Summary for BLAST

This document summarizes the modifications, additions, and work done on the BLAST project, particularly focusing on the completion of Phase 3.

## Overview

BLAST is a security monitoring TUI (Terminal User Interface) tool written in Go using Bubbletea. It provides real-time system monitoring with security-focused features including network monitoring, YARA/YAML-based threat detection, forensic timeline tracking, and multi-channel alerting.

## Phase 1 — Fondations (Completed)

### What was done:
- Project structure with `go.mod` (module `github.com/Lemillion24/blast`)
- CLI with `cobra` (flags `--daemon`, `--config`, `scan`, `version`, `stop`)
- Main TUI model Bubbletea (`AppModel`) with 5 tabs
- Lipgloss styles (BLAST neon green / red / orange palette)
- `monitor` module: CPU, RAM, Disk, top processes (gopsutil)
- Connected `monitor` to TUI via `RefreshMsg` (refresh every second)
- Connected `tui.Start()` in `main.go` (TUI launches at startup)
- All panels implement `tea.Model` (`Init`, `Update`, `View`)
- Typed تيبيات الرسائل: `StatsMsg`, `ConnectionsMsg`, `RulesLoadedMsg`, `ScanResultMsg`
- Panic protection on `p.Status()` (empty slice)
- `go build ./...` + `go vet ./...` pass without errors

### Skills acquired:
- `tea.Model`, channels, goroutine basics

## Phase 2 — Réseau sans capture (Completed)

### What was done:
- Parsing `/proc/net/tcp` and `/proc/net/tcp6`
- Mapping inode → PID via `/proc/[pid]/fd` (`buildInodePIDMap` + `extractInode`)
- Reverse DNS resolution (`net.LookupAddr`)
- Network TUI panel with automatic refresh
- DNS cache with TTL (5 minutes, `sync.RWMutex` thread-safe)
- Free text filter in network panel (`/` to filter, `Esc` to cancel)
- Network + YAML rules correlation (suspicious behavior detection via `ScanConnections`)

### Skills acquired:
- File parsing, maps, net.Lookup

## Phase 3 — Sécurité YARA + règles YAML (Mostly Completed)

### What was done:
- Security TUI panel with rule and alert display
- Loading behavioral YAML rules (`LoadRulesCmd` → `RulesLoadedMsg`)
- Quick scan of at-risk areas (`QuickScanCmd` → `ScanResultMsg`)
- Behavioral stub scan (detects executable .sh scripts)
- YAML rules engine: parses conditions and evaluates them (`matchBehaviorRule`)
- Network + process correlation (e.g., bash + outgoing connection = alert via `ScanConnections`)
- Functional CLI `blast scan <path>` (scans file or directory)
- Alerts module: `Manager` with multi-channel sending (file log via `zerolog`, desktop notifications via `beeep`/notify-send, TUI channel)
- Instantiated `alerts.Manager` and connected to modules (CPU>90%, RAM>90%, scan, network)
- Forensic timeline feeding (sending `forensic.EventMsg` from monitor/security/network)
- Real-time logs feeding (sending `LogLineMsg` from monitor, network, security, forensic)

### What remains to be done:
- Install `libyara-dev` and uncomment `go-yara` in `go.mod`
- Integrate `go-yara` in `internal/security` (real YARA scanning)
- Kill/Suspend process with TUI confirmation
- Add community YARA rules (Malware Bazaar)

### Skills acquired:
- CGO, filepath.Walk, goroutine-based scanning

## Global TUI Fixes

### Problems encountered and corrections:
1. **Overlapping panels** - Fixed by truncating panel content to `contentHeight` lines
2. **Lost data messages when panel inactive** - Fixed by message-type routing instead of only active panel
3. **WindowSizeMsg not propagated** - Fixed by propagating `WindowSizeMsg` and `RefreshMsg` to all panels via `updateAllPanels()`
4. **RAM/Disk displayed in raw bytes** - Fixed by converting bytes to GB before display

## Session 2026-05-02 — Major Implementations

### What was done:
- **DNS cache with 5min TTL**: Thread-safe `sync.RWMutex` in `network.go`
- **IPv6 parsing**: Correctly decodes 32-character hex (little-endian by 4-byte groups)
- **Network text filter**: `/` to input filter, `Esc` to cancel, `c` to clear; searches PID/process/address/hostname
- **YAML rules engine**: `matchBehaviorRule()` evaluates conditions (`file_extension`, `file_executable`, `file_hidden`, `file_in_tmp`, `file_size_gt`)
- **Network + process correlation**: `ScanConnections()` evaluates behavioral rules on active connections (reverse shell detection)
- **Logs feeding**: `model.go` sends `LogLineMsg` from monitor (metrics), network (connections), security (scans/rules), forensic (exports)
- **Forensic feeding**: `model.go` sends `forensic.EventMsg` for each alert (CPU>90%, RAM>90%, scan, network correlation)
- **Alerts manager instantiated**: Created in `New()`, connected via TUI channel, file log (`logs/blast_alerts.log`), desktop notifications for HIGH+ alerts
- **Functional CLI `blast scan`**: Scans file or directory with YAML rules, displays found alerts
- **Dead code removal**: Removed unused `FetchConnectionsCmd` from `network.go`
- **Alert count fix**: Uses `strconv.Itoa` instead of `string(rune('0'+n))` for n≥10
- **Targeted RefreshMsg**: Sent only to monitor, network, security panels (not forensic/logs)

### Bug fixes:
- Bug 13: alertCount display broken for n≥10 → fixed with `strconv.Itoa`
- Bug 14: Reverse DNS blocking main thread → fixed with TTL cache
- Bug 15: IPv6 not parsed → fixed with complete decoding
- Bug 16: Unused `FetchConnectionsCmd` → removed
- Bug 17: Unnecessary `RefreshMsg` to forensic/logs → fixed by targeting

## Current Project State

### Functional components:
| Component | Status |
|----------|--------|
| CLI (cobra) | Complete — `blast`, `version`, `scan <path>` functional |
| TUI 5 tabs (bubbletea) | Complete — constrained rendering, no overlap |
| Monitoring CPU/RAM/Disk/Processes | Complete — refreshed every second |
| Network /proc/net/tcp → PID | Complete — inode→PID mapping, DNS cache, IPv6, text filter |
| Security YAML rules + scan | Complete — rule engine, network correlation, CLI scan |
| Forensic timeline + export | Complete — fed by monitor/security/network, JSON/CSV export |
| Real-time logs | Complete — fed by all modules, scrollable viewport |
| Multi-channel alerts | Complete — Manager instantiated, file log, notify-send, TUI channel |

### To do (next steps):
- Real YARA integration via `go-yara` (requires `libyara-dev` + CGO)
- Kill/Suspend process with TUI confirmation
- Community YARA rules (Malware Bazaar)
- Daemon mode + PID file + `blast stop`
- Deep network capture via `gopacket`/`libpcap`
- Basic DPI (HTTP, DNS, TLS)
- Optional HTML report
- Unit tests
- Windows support

## Key Technical Dependencies

| Library | Usage | CGO Required? |
|---------|-------|---------------|
| charmbracelet/bubbletea | TUI Framework | No |
| charmbracelet/lipgloss | Terminal Styling | No |
| charmbracelet/bubbles | Components (viewport, list) | No |
| spf13/cobra | CLI | No |
| shirou/gopsutil | Cross-platform system metrics | No |
| google/gopacket | Network capture | Yes (libpcap) |
| hillu/go-yara | YARA scanning | Yes (libyara) |
| gen2brain/beeep | Desktop notifications | No |
| rs/zerolog | Structured logging | No |
| gocarina/gocsv | CSV export | No |

## Key Features Implemented

1. **Real-time System Monitoring**: CPU, memory, disk usage with color-coded bars
2. **Process Monitoring**: Top processes sorted by CPU usage
3. **Network Monitoring**: Active connections with PID mapping, DNS resolution, state coloring
4. **Threat Detection**: 
   - Behavioral YAML rules for suspicious file characteristics
   - Network-behavior correlation (e.g., detecting reverse shells)
   - Quick scan of common attack vectors (/tmp, /dev/shm, etc.)
5. **Forensic Analysis**: Timeline of security events with JSON/CSV export capabilities
6. **Logging System**: Real-time logs from all modules with scrollable viewport
7. **Alerting System**: Multi-channel notifications (TUI, desktop, file) for security events
8. **Interactive TUI**: Tab navigation, keyboard shortcuts, filtering, process killing (planned)

## Notes

This summary is based on the project's `Evolution.md` file and represents the state of the BLAST project as of the session dated 2026-05-02. The project follows a phased development approach with clear objectives for each phase.

Generated by Opencode Assistant.