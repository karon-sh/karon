package agent

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net/netip"
	"runtime"
	"strconv"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

var (
	addrAWSIPv6IMDS       = netip.MustParseAddr("fd00:ec2::254")
	addrAWSECSTaskMeta    = netip.MustParseAddr("169.254.170.2")
	procTCP6OutboundState = map[string]string{
		"01": "ESTABLISHED",
		"02": "SYN_SENT",
		"06": "TIME_WAIT",
		"08": "CLOSE_WAIT",
	}
)

// ParseCanonicalIP parses IPv4, IPv6, bracketed IPv6 (`[fd00:ec2::254]`), zoned IPv6, and
// IPv4-mapped IPv6 (`::ffff:169.254.170.2`) into a canonical unmapped netip.Addr.
func ParseCanonicalIP(raw string) (netip.Addr, bool) {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "[")
	s = strings.TrimSuffix(s, "]")
	if zoneIdx := strings.IndexByte(s, '%'); zoneIdx >= 0 {
		s = s[:zoneIdx]
	}
	if s == "" {
		return netip.Addr{}, false
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// IsAWSIPv6IMDS reports whether raw resolves to the AWS EC2 IPv6 Instance Metadata Service (fd00:ec2::254).
func IsAWSIPv6IMDS(raw string) bool {
	addr, ok := ParseCanonicalIP(raw)
	return ok && addr == addrAWSIPv6IMDS
}

// IsAWSECSTaskMetadata reports whether raw resolves to the AWS ECS Task Metadata endpoint (169.254.170.2).
func IsAWSECSTaskMetadata(raw string) bool {
	addr, ok := ParseCanonicalIP(raw)
	return ok && addr == addrAWSECSTaskMeta
}

// DecodeProcNetTCP6Addr decodes a Linux /proc/net/tcp6 `<32-hex-ip>:<4-hex-port>` tuple using
// the host architecture's native endianness (little-endian on amd64/arm64/ppc64le, big-endian on s390x).
func DecodeProcNetTCP6Addr(hexAddrPort string) (netip.Addr, uint32, bool) {
	return DecodeProcNetTCP6AddrWithOrder(hexAddrPort, isBigEndianArch())
}

// DecodeProcNetTCP6AddrWithOrder decodes a Linux /proc/net/tcp6 `<32-hex-ip>:<4-hex-port>` tuple.
// Linux prints s6_addr32[0..3] in host byte order as four 8-hex-character 32-bit words;
// on little-endian hosts (amd64/arm64) each 4-byte word is byte-reversed relative to network order.
func DecodeProcNetTCP6AddrWithOrder(hexAddrPort string, bigEndian bool) (netip.Addr, uint32, bool) {
	hexIP, hexPort, ok := strings.Cut(strings.TrimSpace(hexAddrPort), ":")
	if !ok || len(hexIP) != 32 || len(hexPort) == 0 || len(hexPort) > 4 {
		return netip.Addr{}, 0, false
	}
	rawBytes, err := hex.DecodeString(hexIP)
	if err != nil || len(rawBytes) != 16 {
		return netip.Addr{}, 0, false
	}
	portVal, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	var ip16 [16]byte
	if bigEndian {
		copy(ip16[:], rawBytes)
	} else {
		for w := 0; w < 16; w += 4 {
			ip16[w+0] = rawBytes[w+3]
			ip16[w+1] = rawBytes[w+2]
			ip16[w+2] = rawBytes[w+1]
			ip16[w+3] = rawBytes[w+0]
		}
	}
	return netip.AddrFrom16(ip16).Unmap(), uint32(portVal), true
}

func isBigEndianArch() bool {
	switch runtime.GOARCH {
	case "s390x", "ppc64", "mips", "mips64", "sparc64":
		return true
	default:
		return false
	}
}

// ParseProcNetTCP6Outbound parses Linux /proc/net/tcp6 content into deduplicated outbound
// connections with canonicalized IPv6 / unmapped IPv4 addresses (including fd00:ec2::254).
func ParseProcNetTCP6Outbound(raw string, bigEndian bool) []model.OutboundConnection {
	var out []model.OutboundConnection
	seen := make(map[string]bool)

	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || !strings.HasSuffix(fields[0], ":") {
			continue
		}
		state, ok := procTCP6OutboundState[strings.ToUpper(fields[3])]
		if !ok {
			continue
		}
		addr, port, ok := DecodeProcNetTCP6AddrWithOrder(fields[2], bigEndian)
		if !ok || port == 0 || addr.IsUnspecified() || addr.IsLoopback() {
			continue
		}
		if port >= 32768 && port != 50000 && port != 50051 {
			continue
		}
		canon := addr.String()
		key := fmt.Sprintf("[%s]:%d", canon, port)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, model.OutboundConnection{
			RemoteIP:   canon,
			RemotePort: port,
			Protocol:   InferServiceProtocol(port),
			State:      state,
		})
	}
	return out
}

// checkIMDSAndMetadataEgress audits live process OutboundConns for egress to AWS IPv6 IMDS
// (fd00:ec2::254) and AWS ECS Task Metadata (169.254.170.2).
func checkIMDSAndMetadataEgress(col *postureCollector, p model.ProcessInfo, _, _ string) {
	if len(p.OutboundConns) == 0 {
		return
	}
	highRiskWorkload := IsAIOrMCPProcess(p) || isSandboxedOrUntrustedWorkload(p)
	sev := "HIGH"
	if highRiskWorkload {
		sev = "CRITICAL"
	}

	for _, conn := range p.OutboundConns {
		target := firstStr(conn.RemoteIP, conn.RemoteHost)
		addr, ok := ParseCanonicalIP(target)
		if !ok {
			continue
		}
		switch addr {
		case addrAWSIPv6IMDS:
			col.add(newProcessFinding(
				p,
				"ipv6-imds-egress",
				sev,
				fmt.Sprintf("Live egress to AWS IPv6 IMDS (fd00:ec2::254:%d) from %s", conn.RemotePort, firstStr(p.AppName, p.Name)),
				fmt.Sprintf("PID %d (%s) has an active socket (%s) to AWS IPv6 Instance Metadata Service [fd00:ec2::254]:%d - IPv6 IMDS bypasses IPv4-only 169.254.169.254 firewall rules and exposes IAM instance role credentials.", p.PID, p.Name, firstStr(conn.State, "ESTABLISHED"), conn.RemotePort),
				"Disable IPv6 IMDS (HttpProtocolIpv6=disabled) or enforce IMDSv2 hop-limit=1 and ip6tables/NetworkPolicy egress blocks to fd00:ec2::254/128.",
			))
		case addrAWSECSTaskMeta:
			col.add(newProcessFinding(
				p,
				"ecs-task-metadata-egress",
				sev,
				fmt.Sprintf("Live egress to AWS ECS Task Metadata (169.254.170.2:%d) from %s", conn.RemotePort, firstStr(p.AppName, p.Name)),
				fmt.Sprintf("PID %d (%s) has an active socket (%s) to AWS ECS Task Metadata endpoint 169.254.170.2:%d - SSRF or untrusted execution can steal temporary IAM task role credentials.", p.PID, p.Name, firstStr(conn.State, "ESTABLISHED"), conn.RemotePort),
				"Scope ECS task IAM roles to strict least privilege, isolate untrusted/AI workloads from task metadata access, and restrict outbound egress.",
			))
		}
	}
}

func isSandboxedOrUntrustedWorkload(p model.ProcessInfo) bool {
	if p.IsUnmapped {
		return true
	}
	haystack := strings.ToLower(p.AppName + " " + p.Framework + " " + p.Name + " " + p.Cmdline + " " + p.ServedDir)
	for _, marker := range []string{
		"sandbox", "untrusted", "code-interpreter", "code_interpreter",
		"jupyter", "notebook", "firecracker", "gvisor", "kata", "e2b",
	} {
		if strings.Contains(haystack, marker) {
			return true
		}
	}
	return false
}
