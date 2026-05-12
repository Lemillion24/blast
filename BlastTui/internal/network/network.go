// Package network gère la surveillance du trafic réseau.
// Il mappe les connexions TCP/UDP aux processus via /proc/net et résout
// les adresses distantes en noms de domaine (DNS inverse).
package network

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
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
	var conns []Connection

	// Lire les connexions TCP depuis /proc/net/tcp
	tcpConns, err := parseProcNetTCP("/proc/net/tcp")
	if err == nil {
		conns = append(conns, tcpConns...)
	}

	// IPv6
	tcp6Conns, err := parseProcNetTCP("/proc/net/tcp6")
	if err == nil {
		conns = append(conns, tcp6Conns...)
	}

	// Construire la map inode → PID pour la corrélation
	inodePID, inodeName := buildInodePIDMap()

	// Résolution DNS (asynchrone en production, synchrone ici pour simplicité)
	for i := range conns {
		if inode, ok := extractInode(conns[i]); ok {
			if pid, found := inodePID[inode]; found {
				conns[i].PID = pid
				conns[i].ProcessName = inodeName[inode]
			}
		}
		conns[i].Hostname = resolveHostname(conns[i].RemoteAddr)
	}

	return conns, nil
}

// parseProcNetTCP lit et parse /proc/net/tcp ou /proc/net/tcp6.
func parseProcNetTCP(path string) ([]Connection, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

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
			Protocol:   "tcp",
			Inode:      inode,
		})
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

// buildInodePIDMap parcourt /proc/[pid]/fd pour associer chaque inode socket à un PID.
func buildInodePIDMap() (map[string]int, map[string]string) {
	inodePID := make(map[string]int)
	inodeName := make(map[string]string)

	procDir, err := os.Open("/proc")
	if err != nil {
		return inodePID, inodeName
	}
	defer procDir.Close()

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

// dnsCache stocke les résolutions DNS avec un TTL pour éviter les lookups bloquants répétés.
var dnsCache = struct {
	sync.RWMutex
	entries map[string]dnsCacheEntry
}{entries: make(map[string]dnsCacheEntry)}

type dnsCacheEntry struct {
	hostname string
	expires  time.Time
}

const dnsCacheTTL = 5 * time.Minute

// resolveHostname fait une résolution DNS inverse pour l'adresse distante,
// avec cache pour éviter de bloquer le thread principal.
func resolveHostname(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return ""
	}
	if host == "0.0.0.0" || host == "::" || host == "127.0.0.1" || host == "::1" {
		return ""
	}

	// Vérifier le cache
	dnsCache.RLock()
	if entry, ok := dnsCache.entries[host]; ok && time.Now().Before(entry.expires) {
		dnsCache.RUnlock()
		return entry.hostname
	}
	dnsCache.RUnlock()

	// Résolution avec timeout implicite du resolver système
	names, err := net.LookupAddr(host)
	hostname := host
	if err == nil && len(names) > 0 {
		hostname = strings.TrimSuffix(names[0], ".")
	}

	// Stocker en cache
	dnsCache.Lock()
	dnsCache.entries[host] = dnsCacheEntry{hostname: hostname, expires: time.Now().Add(dnsCacheTTL)}
	dnsCache.Unlock()

	return hostname
}
