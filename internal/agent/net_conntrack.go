package agent

import (
	"bufio"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

const (
	maxConntrackBytes   = 4 << 20 // 4 MiB hard cap so large NAT tables never spike agent RSS
	maxConntrackEntries = 100     // cap deduplicated short-lived flows per sweep
)

// CollectConntrackOutbound passively inspects Linux netfilter conntrack (/proc/net/nf_conntrack)
// when explicitly enabled via --net-conntrack / scan.net_conntrack. It captures bursty short-lived
// outbound TCP flows (including TIME_WAIT / FIN_WAIT / CLOSE_WAIT / SYN_SENT) that close between
// /proc/net/tcp polling intervals while preserving strict read-only, zero-CGO resource bounds.
// Returns nil cleanly on non-Linux hosts or when /proc/net/nf_conntrack is unavailable.
func CollectConntrackOutbound(localIPs []string) []model.OutboundConnection {
	if runtime.GOOS != "linux" {
		return nil
	}
	var f *os.File
	var err error
	for _, candidate := range []string{"/proc/net/nf_conntrack", "/proc/net/ip_conntrack"} {
		f, err = os.Open(candidate)
		if err == nil {
			break
		}
	}
	if f == nil {
		return nil
	}
	defer f.Close()

	ipSet := make(map[string]bool, len(localIPs))
	for _, ip := range localIPs {
		if clean := strings.TrimSpace(ip); clean != "" {
			ipSet[clean] = true
		}
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConntrackBytes))
	if err != nil || len(raw) == 0 {
		return nil
	}
	return ParseConntrackTable(string(raw), ipSet, maxConntrackEntries)
}

var conntrackTCPStates = map[string]bool{
	"ESTABLISHED": true,
	"TIME_WAIT":   true,
	"FIN_WAIT":    true,
	"CLOSE_WAIT":  true,
	"SYN_SENT":    true,
	"SYN_RECV":    true,
	"LAST_ACK":    true,
}

// ParseConntrackTable parses Linux /proc/net/nf_conntrack lines into deduplicated outbound service connections.
// Example line:
//
//	ipv4 2 tcp 6 118 TIME_WAIT src=10.77.1.50 dst=10.96.14.22 sport=49122 dport=5432 src=10.96.14.22 dst=10.77.1.50 sport=5432 dport=49122 [ASSURED]
func ParseConntrackTable(raw string, localIPs map[string]bool, maxEntries int) []model.OutboundConnection {
	if maxEntries <= 0 {
		maxEntries = maxConntrackEntries
	}
	canonLocal := canonicalizeIPSet(localIPs)

	var out []model.OutboundConnection
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(strings.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for scanner.Scan() {
		if len(out) >= maxEntries {
			break
		}
		conn, key, ok := parseConntrackLine(scanner.Text(), canonLocal)
		if !ok || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, conn)
	}
	return out
}

func canonicalizeIPSet(localIPs map[string]bool) map[string]bool {
	canonLocal := make(map[string]bool, len(localIPs))
	for ip := range localIPs {
		clean := strings.TrimSpace(ip)
		if parsed := net.ParseIP(clean); parsed != nil {
			canonLocal[parsed.String()] = true
		} else if clean != "" {
			canonLocal[clean] = true
		}
	}
	return canonLocal
}

func parseConntrackLine(rawLine string, canonLocal map[string]bool) (model.OutboundConnection, string, bool) {
	line := strings.TrimSpace(rawLine)
	if line == "" {
		return model.OutboundConnection{}, "", false
	}
	fields := strings.Fields(line)
	if !isConntrackTCPLine(fields) {
		return model.OutboundConnection{}, "", false
	}
	state, origSrc, origDst, origDPort := parseConntrackOriginalTuple(fields)
	if origSrc == "" || origDst == "" || origDPort == 0 {
		return model.OutboundConnection{}, "", false
	}
	if srcIP := net.ParseIP(origSrc); srcIP != nil {
		origSrc = srcIP.String()
	}
	// Only record outbound traffic originating from this host when localIPs are known.
	if len(canonLocal) > 0 && !canonLocal[origSrc] {
		return model.OutboundConnection{}, "", false
	}
	// Skip loopback and high ephemeral destination ports (keep DB2 50000 & gRPC 50051).
	parsedDst := net.ParseIP(origDst)
	if parsedDst == nil || parsedDst.IsLoopback() || parsedDst.IsUnspecified() {
		return model.OutboundConnection{}, "", false
	}
	if origDPort >= 32768 && origDPort != 50000 && origDPort != 50051 {
		return model.OutboundConnection{}, "", false
	}
	canonDst := parsedDst.String()
	key := net.JoinHostPort(canonDst, strconv.FormatUint(uint64(origDPort), 10))
	if state == "" {
		state = "CONNTRACK"
	}
	return model.OutboundConnection{
		RemoteIP:   canonDst,
		RemotePort: origDPort,
		Protocol:   InferServiceProtocol(origDPort),
		State:      "CONNTRACK:" + state,
	}, key, true
}

func isConntrackTCPLine(fields []string) bool {
	for i := 0; i < len(fields) && i < 4; i++ {
		if fields[i] == "tcp" {
			return true
		}
	}
	return false
}

// parseConntrackOriginalTuple reads only the FIRST src=/dst=/dport= tuple (original direction, stopping before the reply tuple's src=).
func parseConntrackOriginalTuple(fields []string) (state, origSrc, origDst string, origDPort uint32) {
	for _, tok := range fields {
		if origSrc != "" && strings.HasPrefix(tok, "src=") {
			break
		}
		switch {
		case state == "" && conntrackTCPStates[tok]:
			state = tok
		case origSrc == "" && strings.HasPrefix(tok, "src="):
			origSrc = strings.TrimPrefix(tok, "src=")
		case origDst == "" && strings.HasPrefix(tok, "dst="):
			origDst = strings.TrimPrefix(tok, "dst=")
		case origDPort == 0 && strings.HasPrefix(tok, "dport="):
			if p, err := strconv.ParseUint(strings.TrimPrefix(tok, "dport="), 10, 16); err == nil {
				origDPort = uint32(p)
			}
		}
	}
	return state, origSrc, origDst, origDPort
}
