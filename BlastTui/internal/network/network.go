// Package network gère la surveillance du trafic réseau.
// Il mappe les connexions TCP/UDP aux processus via /proc/net et résout
// les adresses distantes en noms de domaine (DNS inverse).
package network

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Connection représente une connexion réseau active avec son processus propriétaire.
type Connection struct {
	PID         int
	ProcessName string
	LocalAddr   string
	RemoteAddr  string
	State       string
	Hostname    string // résolution DNS inverse de RemoteAddr
	Protocol    string // "tcp" | "udp"
	Inode       string // inode socket pour corrélation PID
}

// ListConnections lit /proc/net/tcp (et tcp6) et corrèle avec /proc/[pid]/fd.
// C'est l'approche sans libpcap — fonctionne sans privilèges root.
func ListConnections() ([]Connection, error) {
	return ListConnectionsWithOptions(true)
}

// ListConnectionsWithOptions permet de désactiver la résolution DNS coûteuse.
func ListConnectionsWithOptions(resolveDNS bool) ([]Connection, error) {
	var conns []Connection
	var parseErrors []error
	for _, source := range []struct {
		path     string
		protocol string
	}{
		{path: "/proc/net/tcp", protocol: "tcp"},
		{path: "/proc/net/tcp6", protocol: "tcp"},
		{path: "/proc/net/udp", protocol: "udp"},
		{path: "/proc/net/udp6", protocol: "udp"},
	} {
		parsed, err := parseProcNet(source.path, source.protocol)
		if err != nil {
			parseErrors = append(parseErrors, fmt.Errorf("parse %s: %w", source.path, err))
			continue
		}
		conns = append(conns, parsed...)
	}

	// Construire la map inode → PID (avec cache)
	inodePID, inodeName := getCachedInodePIDMap()

	for i := range conns {
		if inode, ok := extractInode(conns[i]); ok {
			if pid, found := inodePID[inode]; found {
				conns[i].PID = pid
				conns[i].ProcessName = inodeName[inode]
			}
		}
	}
	if resolveDNS {
		resolveHostnames(conns)
	}

	return conns, errors.Join(parseErrors...)
}

// parseProcNetTCP lit et parse /proc/net/tcp ou /proc/net/tcp6.
func parseProcNetTCP(path string) ([]Connection, error) {
	return parseProcNet(path, "tcp")
}

func parseProcNet(path, protocol string) ([]Connection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	var conns []Connection
	scanner := bufio.NewScanner(f)
	scanner.Scan() // skip header

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}

		localAddr := hexToAddr(fields[1])
		remoteAddr := hexToAddr(fields[2])
		state := tcpState(fields[3])

		inode := ""
		if len(fields) > 9 {
			inode = fields[9]
		}

		conns = append(conns, Connection{
			LocalAddr:  localAddr,
			RemoteAddr: remoteAddr,
			State:      state,
			Protocol:   protocol,
			Inode:      inode,
		})
	}
	if err := scanner.Err(); err != nil {
		return conns, fmt.Errorf("read %s: %w", path, err)
	}
	return conns, nil
}

// hexToAddr convertit "0F02000A:1F90" en "10.0.2.15:8080" (IPv4)
// ou "0000000000000000FFFF00000100007F:1F90" en "[::ffff:127.0.0.1]:8080" (IPv6).
func hexToAddr(hexAddr string) string {
	parts := strings.Split(hexAddr, ":")
	if len(parts) != 2 {
		return hexAddr
	}

	ipHex := parts[0]
	portHex := parts[1]

	port, _ := strconv.ParseInt(portHex, 16, 32)

	if len(ipHex) == 8 { // IPv4
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			val, _ := strconv.ParseUint(ipHex[6-i*2:8-i*2], 16, 8)
			b[i] = byte(val)
		}
		ip := net.IP(b)
		return fmt.Sprintf("%s:%d", ip.String(), port)
	}

	if len(ipHex) == 32 { // IPv6
		raw, err := hex.DecodeString(ipHex)
		if err != nil {
			return fmt.Sprintf("%s:%d", ipHex, port)
		}
		// /proc/net/tcp6 stocke l'IPv6 en 4 groupes de 32 bits, chacun en little-endian
		for i := 0; i < 4; i++ {
			group := raw[i*4 : (i+1)*4]
			binary.BigEndian.PutUint32(group, binary.LittleEndian.Uint32(group))
		}
		ip := net.IP(raw)
		return fmt.Sprintf("[%s]:%d", ip.String(), port)
	}

	return fmt.Sprintf("%s:%d", ipHex, port)
}

// tcpState convertit le code hexadécimal d'état TCP en libellé lisible.
func tcpState(hex string) string {
	states := map[string]string{
		"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
		"04": "FIN_WAIT1", "05": "FIN_WAIT2", "06": "TIME_WAIT",
		"07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK",
		"0A": "LISTEN", "0B": "CLOSING",
	}
	if s, ok := states[strings.ToUpper(hex)]; ok {
		return s
	}
	return "UNKNOWN"
}

// --- Cache inode → PID (évite de scanner tout /proc à chaque seconde) ---

var inodeCache = struct {
	sync.Mutex
	pidMap  map[string]int
	nameMap map[string]string
	expires time.Time
}{
	pidMap:  make(map[string]int),
	nameMap: make(map[string]string),
}

const inodeCacheTTL = 2 * time.Second

// getCachedInodePIDMap retourne la map inode→PID, reconstruite au maximum
// toutes les inodeCacheTTL secondes.
func getCachedInodePIDMap() (map[string]int, map[string]string) {
	inodeCache.Lock()
	defer inodeCache.Unlock()

	if time.Now().Before(inodeCache.expires) {
		return inodeCache.pidMap, inodeCache.nameMap
	}

	inodeCache.pidMap, inodeCache.nameMap = buildInodePIDMap()
	inodeCache.expires = time.Now().Add(inodeCacheTTL)
	return inodeCache.pidMap, inodeCache.nameMap
}

// buildInodePIDMap parcourt /proc/[pid]/fd pour associer chaque inode socket à un PID.
func buildInodePIDMap() (map[string]int, map[string]string) {
	inodePID := make(map[string]int)
	inodeName := make(map[string]string)

	procDir, err := os.Open("/proc")
	if err != nil {
		return inodePID, inodeName
	}
	defer func() { _ = procDir.Close() }()

	entries, _ := procDir.Readdir(-1)
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}

		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}

		commBytes, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
		procName := strings.TrimSpace(string(commBytes))

		for _, fd := range fds {
			link, err := os.Readlink(fmt.Sprintf("%s/%s", fdDir, fd.Name()))
			if err != nil {
				continue
			}
			if strings.HasPrefix(link, "socket:[") {
				inode := strings.TrimSuffix(strings.TrimPrefix(link, "socket:["), "]")
				inodePID[inode] = pid
				inodeName[inode] = procName
			}
		}
	}
	return inodePID, inodeName
}

// extractInode retourne l'inode socket stocké dans la Connection.
func extractInode(c Connection) (string, bool) {
	if c.Inode == "" || c.Inode == "0" {
		return "", false
	}
	return c.Inode, true
}

// --- Cache DNS avec TTL (corrigé : pas de race TOCTOU) ---

var dnsCache = struct {
	sync.Mutex
	entries map[string]dnsCacheEntry
	ttl     time.Duration
}{entries: make(map[string]dnsCacheEntry), ttl: 5 * time.Minute}

type dnsCacheEntry struct {
	hostname string
	expires  time.Time
}

// dnsLookupTimeout est le timeout pour les résolutions DNS inverses.
const dnsLookupTimeout = 3 * time.Second

// SetDNSCacheTTL applique le TTL de configuration aux futures résolutions.
func SetDNSCacheTTL(ttl time.Duration) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	dnsCache.Lock()
	dnsCache.ttl = ttl
	dnsCache.Unlock()
}

// resolveHostnames parallélise les recherches avec au plus huit workers.
func resolveHostnames(conns []Connection) {
	jobs := make(chan int)
	workerCount := min(8, len(conns))
	if workerCount == 0 {
		return
	}
	var wg sync.WaitGroup
	wg.Add(workerCount)
	for range workerCount {
		go func() {
			defer wg.Done()
			for i := range jobs {
				if conns[i].State == "ESTABLISHED" {
					conns[i].Hostname = resolveHostname(conns[i].RemoteAddr)
				}
			}
		}()
	}
	for i := range conns {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
}

// resolveHostname fait une résolution DNS inverse avec cache thread-safe et timeout.
// Le Mutex unique élimine la race TOCTOU de l'ancien pattern RLock/RUnlock/Lock.
func resolveHostname(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if host == "0.0.0.0" || host == "::" || host == "127.0.0.1" || host == "::1" {
		return ""
	}

	dnsCache.Lock()
	if entry, ok := dnsCache.entries[host]; ok && time.Now().Before(entry.expires) {
		dnsCache.Unlock()
		return entry.hostname
	}
	dnsCache.Unlock()

	// Résolution hors du lock avec timeout pour éviter les blocages réseau
	ctx, cancel := context.WithTimeout(context.Background(), dnsLookupTimeout)
	defer cancel()
	r := net.Resolver{}
	names, err := r.LookupAddr(ctx, host)
	hostname := host
	if err == nil && len(names) > 0 {
		hostname = strings.TrimSuffix(names[0], ".")
	}

	// Stocker en cache — un seul writer peut gagner, les doublons sont bénins
	dnsCache.Lock()
	ttl := dnsCache.ttl
	dnsCache.entries[host] = dnsCacheEntry{hostname: hostname, expires: time.Now().Add(ttl)}
	dnsCache.Unlock()

	return hostname
}
