package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	glPktStunReq    byte = 0x01
	glPktStunResp   byte = 0x02
	glPktRelayBind  byte = 0x03
	glPktRelayBound byte = 0x04
	glPktRelayData  byte = 0x05
	glPktRelayPing  byte = 0x06
	glPktRelayPong  byte = 0x07
	glPktP2PPunch   byte = 0x10
	glPktP2PPunchOK byte = 0x11
	// In-band P2P candidate discovery carried inside glPktRelayData (never collides with WireGuard headers).
	glPktP2PDisco byte = 0x12

	// 13th-byte sender role tag on P2P punch frames (backward-compatible with >=12 parsers;
	// prevents loopback / NAT hairpin self-reflection from falsely claiming P2P upgrade).
	glPunchRoleClient byte = 0x01

	glNatCone         = "cone"
	glNatSymmetricSeq = "symmetric_seq"
	glNatSymmetric    = "symmetric"

	// Mobile (iOS 50MB Jetsam safe): 64 ephemeral protected sockets with small 64 KiB probe buffers;
	// only the single winning socket is promoted to 2 MiB buffers and the other 63 close immediately.
	glBirthdayMobileSockets = 64
	glBirthdaySprayPerWave  = 256

	glMaxPacket = 2048
)

func glBuildClientPunch(pktType byte, sid [8]byte) [13]byte {
	var b [13]byte
	b[0], b[1], b[2], b[3] = 'P', 'L', 0x01, pktType
	copy(b[4:12], sid[:])
	b[12] = glPunchRoleClient
	return b
}

type glDiscoMsg struct {
	Stun  string   `json:"stun,omitempty"`
	Stun2 string   `json:"stun2,omitempty"`
	Nat   string   `json:"nat,omitempty"`
	IPv6  []string `json:"ipv6,omitempty"`
	LAN   []string `json:"lan,omitempty"`
	Reply bool     `json:"reply,omitempty"`
}

func glBuildDiscoPayload(msg glDiscoMsg) []byte {
	b, err := json.Marshal(msg)
	if err != nil || len(b) > 740 {
		return nil
	}
	out := make([]byte, 4+len(b))
	out[0], out[1], out[2], out[3] = 'P', 'L', 0x01, glPktP2PDisco
	copy(out[4:], b)
	return out
}

func glClassifyNAT(stun1, stun2 string) string {
	h1, p1Str, err1 := net.SplitHostPort(strings.TrimSpace(stun1))
	h2, p2Str, err2 := net.SplitHostPort(strings.TrimSpace(stun2))
	if err1 != nil || err2 != nil || h1 == "" || h2 == "" {
		return ""
	}
	p1, err1 := strconv.Atoi(p1Str)
	p2, err2 := strconv.Atoi(p2Str)
	if err1 != nil || err2 != nil || p1 <= 0 || p2 <= 0 {
		return ""
	}
	if h1 == h2 && p1 == p2 {
		return glNatCone
	}
	diff := p1 - p2
	if diff < 0 {
		diff = -diff
	}
	if h1 == h2 && diff <= 16 {
		return glNatSymmetricSeq
	}
	return glNatSymmetric
}

func glIsSymmetricNAT(nat string) bool {
	return nat == glNatSymmetric || nat == glNatSymmetricSeq
}

func glRandomUniquePorts(count int, exclude int) []int {
	if count <= 0 {
		return nil
	}
	seen := make(map[int]struct{}, count+1)
	if exclude > 0 {
		seen[exclude] = struct{}{}
	}
	out := make([]int, 0, count)
	var rb [512]byte
	for len(out) < count {
		if _, err := rand.Read(rb[:]); err != nil {
			break
		}
		for i := 0; i+1 < len(rb) && len(out) < count; i += 2 {
			v := int(binary.BigEndian.Uint16(rb[i : i+2]))
			port := 1025 + (v % (65535 - 1025 + 1))
			if _, dup := seen[port]; dup {
				continue
			}
			seen[port] = struct{}{}
			out = append(out, port)
		}
	}
	return out
}

func glParseDiscoPayload(inner []byte) (*glDiscoMsg, bool) {
	if len(inner) < 6 || inner[0] != 'P' || inner[1] != 'L' || inner[2] != 0x01 || inner[3] != glPktP2PDisco {
		return nil, false
	}
	var msg glDiscoMsg
	if err := json.Unmarshal(inner[4:], &msg); err != nil {
		return nil, false
	}
	return &msg, true
}

func glIsLikelyWireGuard(b []byte) bool {
	return len(b) >= 32 && b[0] >= 1 && b[0] <= 4 && b[1] == 0 && b[2] == 0 && b[3] == 0
}

func glIsPrivateIPv4(ip net.IP) bool {
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	if v4[0] == 10 {
		return true
	}
	if v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31 {
		return true
	}
	if v4[0] == 192 && v4[1] == 168 {
		return true
	}
	if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 && !(v4[0] == 100 && v4[1] == 118) {
		return true
	}
	return false
}

type MobileP2PTunnelSpec struct {
	Tag               string   `json:"tag"`
	ProfileID         string   `json:"profile_id"`
	ProfileName       string   `json:"profile_name"`
	ManagedServer     string   `json:"managed_server"`
	DeviceCode        string   `json:"device_code"`
	DeviceID          string   `json:"device_id"`
	LicenseKey        string   `json:"license_key"`
	SessionID         string   `json:"session_id"`
	ClientWgPublicKey string   `json:"client_wg_public_key"`
	GatewayDirect     string   `json:"gateway_direct"`
	GatewayIPv6Addrs  []string `json:"gateway_ipv6_addrs"`
	GatewayStunAddr   string   `json:"gateway_stun_addr"`
	RelayUDPServer    string   `json:"relay_udp_server"`
	RelayTCPServer    string   `json:"relay_tcp_server"`
	RelayIP           string   `json:"relay_ip"`
	StunTicket        string   `json:"stun_ticket"`
	RelayBindTicket   string   `json:"relay_bind_ticket"`
	TicketExpiresAt   int64    `json:"ticket_expires_at"`
	TransportPolicy   string   `json:"transport_policy"`
	PlaceholderPort   uint16   `json:"placeholder_port"`
}

type MobileP2PStatus struct {
	TransportMode     string  `json:"transportMode"`
	PeerAddr          string  `json:"peerAddr"`
	ObservedStun      string  `json:"observedStun"`
	LocalMuxPort      uint16  `json:"localMuxPort"`
	GatewayOnline     bool    `json:"gatewayOnline"`
	RelayUsedBytes    uint64  `json:"relayUsedBytes"`
	RelayQuotaBytes   uint64  `json:"relayQuotaBytes"`
	EffectiveRateMbps float64 `json:"effectiveRateMbps"`
	LastActivityUnix  int64   `json:"lastActivityUnix"`
	LastError         string  `json:"lastError"`
}

type mobileP2PTunnel struct {
	spec      MobileP2PTunnelSpec
	sid       [8]byte
	policy    string
	protectFn func(int32)
	logFn     func(string, ...interface{})
	onChange  func()

	localWG *net.UDPConn
	extV4   *net.UDPConn
	extV6   *net.UDPConn
	stopCh  chan struct{}
	once    sync.Once

	mu              sync.RWMutex
	localPort       uint16
	wgClientAddr    *net.UDPAddr
	relayUDPAddr    *net.UDPAddr
	stun2UDPAddr    *net.UDPAddr
	observedStun2   string
	natType         string
	peerNat         string
	gwDirectAddr    *net.UDPAddr
	gwStunAddr      *net.UDPAddr
	gwV6Addrs       []*net.UDPAddr
	gwLanAddrs      []*net.UDPAddr
	directV4        *net.UDPAddr
	directV6        *net.UDPAddr
	birthdayV4      *net.UDPConn
	directViaBday   bool
	lastDirectV4    time.Time
	lastDirectV6    time.Time
	lastPunchSent   time.Time
	lastDiscoSent   time.Time
	lastBirthdayAt  time.Time
	birthdayRunning bool
	hardSymLogged   bool
	punching        bool
	udpRelayBound   bool
	lastUDPPing     time.Time
	lastUDPPong     time.Time
	missedUDPPongs  int
	relayTicket     []byte
	stunTicket      []byte
	ticketExpires   int64
	tcpConn         net.Conn
	tcpMu           sync.Mutex
	tcpConnecting   bool
	status          MobileP2PStatus
}

var (
	glMu      sync.Mutex
	glSnapMu  sync.Mutex
	glTunnels []*mobileP2PTunnel
	glWorkDir string
)

func glNormalizePolicy(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "p2p_only", "p2p":
		return "p2p_only"
	case "relay_only", "relay":
		return "relay_only"
	default:
		return "auto"
	}
}

// StartGoLanP2PFromWorkDir loads <workDir>/golan_p2p.json (if present), launches
// in-process P2P/Relay loopback bridges inside the VPN process (surviving iOS
// screen-lock & Android VpnService socket protection), and rewrites each P2P
// outbound's server_port to the live bound 127.0.0.1 port before libbox starts.
func StartGoLanP2PFromWorkDir(
	configJSON string,
	workDir string,
	protectFn func(int32),
	logFn func(string, ...interface{}),
) string {
	StopGoLanP2P()
	if workDir == "" {
		return configJSON
	}
	sidecar := filepath.Join(workDir, "golan_p2p.json")
	raw, err := os.ReadFile(sidecar)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return configJSON
	}
	var specs []MobileP2PTunnelSpec
	if err := json.Unmarshal(raw, &specs); err != nil || len(specs) == 0 {
		return configJSON
	}

	portMap := make(map[string]uint16, len(specs))
	started := make([]*mobileP2PTunnel, 0, len(specs))
	for _, spec := range specs {
		t, err := startMobileP2PTunnel(spec, protectFn, logFn, func() {
			glPersistStatusSnapshot(workDir)
		})
		if err != nil {
			if logFn != nil {
				logFn("[GoLan-P2P] start %s failed: %v", spec.Tag, err)
			}
			continue
		}
		portMap[spec.Tag] = t.localPort
		started = append(started, t)
		if logFn != nil {
			logFn("[GoLan-P2P] ready tag=%s local=127.0.0.1:%d policy=%s", spec.Tag, t.localPort, t.policy)
		}
	}

	glMu.Lock()
	glTunnels = started
	glWorkDir = workDir
	glMu.Unlock()
	glPersistStatusSnapshot(workDir)
	for _, t := range started {
		t.startLoops()
	}

	if len(portMap) == 0 {
		return configJSON
	}
	return rewriteGoLanP2PPorts(configJSON, portMap)
}

// StopGoLanP2P tears down all active in-process P2P/Relay bridges cleanly.
func StopGoLanP2P() {
	glMu.Lock()
	active := glTunnels
	wd := glWorkDir
	glTunnels = nil
	glWorkDir = ""
	glMu.Unlock()

	for _, t := range active {
		t.close()
	}
	if wd != "" {
		_ = os.Remove(filepath.Join(wd, "golan_p2p_status.json"))
	}
}

func glPersistStatusSnapshot(workDir string) {
	if workDir == "" {
		return
	}
	glSnapMu.Lock()
	defer glSnapMu.Unlock()
	glMu.Lock()
	list := append([]*mobileP2PTunnel(nil), glTunnels...)
	glMu.Unlock()

	snap := make(map[string]MobileP2PStatus, len(list)*2)
	for _, t := range list {
		t.mu.RLock()
		st := t.status
		t.mu.RUnlock()
		snap[t.spec.Tag] = st
		if t.spec.ProfileID != "" {
			snap[t.spec.ProfileID] = st
		}
	}
	b, err := json.Marshal(snap)
	if err != nil {
		return
	}
	tmp := filepath.Join(workDir, "golan_p2p_status.json.tmp")
	dst := filepath.Join(workDir, "golan_p2p_status.json")
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, dst)
	}
}

func rewriteGoLanP2PPorts(configJSON string, portMap map[string]uint16) string {
	var root map[string]any
	if err := json.Unmarshal([]byte(configJSON), &root); err != nil {
		return configJSON
	}
	outs, ok := root["outbounds"].([]any)
	if !ok {
		return configJSON
	}
	changed := false
	for _, item := range outs {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tag, _ := obj["tag"].(string)
		port, hit := portMap[tag]
		if !hit || port == 0 {
			continue
		}
		obj["server"] = "127.0.0.1"
		obj["server_port"] = int(port)
		changed = true
	}
	if !changed {
		return configJSON
	}
	out, err := json.Marshal(root)
	if err != nil {
		return configJSON
	}
	return string(out)
}

func glListenProtectedUDP(network, addr string, protectFn func(int32)) (*net.UDPConn, error) {
	return glListenProtectedUDPWithBuf(network, addr, protectFn, 2*1024*1024)
}

func glListenProtectedUDPWithBuf(network, addr string, protectFn func(int32), bufBytes int) (*net.UDPConn, error) {
	lc := net.ListenConfig{
		Control: func(_, _ string, c syscall.RawConn) error {
			if protectFn == nil {
				return nil
			}
			_ = c.Control(func(fd uintptr) {
				protectFn(int32(fd))
			})
			return nil
		},
	}
	pc, err := lc.ListenPacket(context.Background(), network, addr)
	if err != nil {
		return nil, err
	}
	u, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type")
	}
	if bufBytes > 0 {
		_ = u.SetReadBuffer(bufBytes)
		_ = u.SetWriteBuffer(bufBytes)
	}
	return u, nil
}

func glProtectedResolver(protectFn func(int32)) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := &net.Dialer{
				Timeout: 3 * time.Second,
				Control: func(_, _ string, c syscall.RawConn) error {
					if protectFn == nil {
						return nil
					}
					_ = c.Control(func(fd uintptr) {
						protectFn(int32(fd))
					})
					return nil
				},
			}
			// Try AliDNS then DNSPod via protected UDP 53 (both excluded from iOS utun & Android VpnService)
			if conn, err := d.DialContext(ctx, "udp4", "223.5.5.5:53"); err == nil {
				return conn, nil
			}
			return d.DialContext(ctx, "udp4", "119.29.29.29:53")
		},
	}
}

func startMobileP2PTunnel(
	spec MobileP2PTunnelSpec,
	protectFn func(int32),
	logFn func(string, ...interface{}),
	onChange func(),
) (*mobileP2PTunnel, error) {
	sidBytes, err := hex.DecodeString(strings.TrimSpace(spec.SessionID))
	if err != nil || len(sidBytes) != 8 {
		return nil, fmt.Errorf("invalid session_id")
	}
	var sid [8]byte
	copy(sid[:], sidBytes)

	localWG, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		return nil, err
	}
	_ = localWG.SetReadBuffer(2 * 1024 * 1024)
	_ = localWG.SetWriteBuffer(2 * 1024 * 1024)

	extV4, err := glListenProtectedUDP("udp4", "0.0.0.0:0", protectFn)
	if err != nil {
		_ = localWG.Close()
		return nil, err
	}
	extV6, _ := glListenProtectedUDP("udp6", "[::]:0", protectFn)

	localPort := uint16(localWG.LocalAddr().(*net.UDPAddr).Port)
	relayTicket, _ := base64.RawURLEncoding.DecodeString(strings.TrimSpace(spec.RelayBindTicket))
	stunTicket, _ := base64.RawURLEncoding.DecodeString(strings.TrimSpace(spec.StunTicket))

	var relayUDP *net.UDPAddr
	if spec.RelayIP != "" {
		portStr := "34780"
		if _, p, err := net.SplitHostPort(spec.RelayUDPServer); err == nil && p != "" {
			portStr = p
		}
		relayUDP, _ = net.ResolveUDPAddr("udp4", net.JoinHostPort(spec.RelayIP, portStr))
	}
	if relayUDP == nil && spec.RelayUDPServer != "" {
		relayUDP, _ = net.ResolveUDPAddr("udp4", spec.RelayUDPServer)
	}
	var stun2UDP *net.UDPAddr
	if relayUDP != nil && relayUDP.Port > 0 && relayUDP.Port+2 <= 65535 {
		ipCopy := append(net.IP(nil), relayUDP.IP...)
		stun2UDP = &net.UDPAddr{IP: ipCopy, Port: relayUDP.Port + 2}
	}
	var gwDirect, gwStun *net.UDPAddr
	if spec.GatewayDirect != "" {
		gwDirect, _ = net.ResolveUDPAddr("udp", spec.GatewayDirect)
	}
	if spec.GatewayStunAddr != "" {
		gwStun, _ = net.ResolveUDPAddr("udp4", spec.GatewayStunAddr)
	}
	var gwV6 []*net.UDPAddr
	for _, raw := range spec.GatewayIPv6Addrs {
		if a, err := net.ResolveUDPAddr("udp6", strings.TrimSpace(raw)); err == nil {
			gwV6 = append(gwV6, a)
		}
	}

	t := &mobileP2PTunnel{
		spec:          spec,
		sid:           sid,
		policy:        glNormalizePolicy(spec.TransportPolicy),
		protectFn:     protectFn,
		logFn:         logFn,
		onChange:      onChange,
		localWG:       localWG,
		extV4:         extV4,
		extV6:         extV6,
		stopCh:        make(chan struct{}),
		localPort:     localPort,
		relayUDPAddr:  relayUDP,
		stun2UDPAddr:  stun2UDP,
		gwDirectAddr:  gwDirect,
		gwStunAddr:    gwStun,
		gwV6Addrs:     gwV6,
		relayTicket:   relayTicket,
		stunTicket:    stunTicket,
		ticketExpires: spec.TicketExpiresAt,
		status: MobileP2PStatus{
			TransportMode:    "connecting",
			LocalMuxPort:     localPort,
			GatewayOnline:    true,
			LastActivityUnix: time.Now().Unix(),
		},
	}

	return t, nil
}

func (t *mobileP2PTunnel) startLoops() {
	go t.localReadLoop()
	go t.extReadLoop(t.extV4, false)
	if t.extV6 != nil {
		go t.extReadLoop(t.extV6, true)
	}
	go t.controlLoop()
}

func (t *mobileP2PTunnel) close() {
	t.once.Do(func() {
		close(t.stopCh)
		_ = t.localWG.Close()
		_ = t.extV4.Close()
		if t.extV6 != nil {
			_ = t.extV6.Close()
		}
		t.mu.Lock()
		c := t.tcpConn
		bc := t.birthdayV4
		t.tcpConn = nil
		t.birthdayV4 = nil
		t.directViaBday = false
		t.mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		if bc != nil {
			_ = bc.Close()
		}
	})
}

func (t *mobileP2PTunnel) sendRelayInner(inner []byte) {
	if len(inner) == 0 || 12+len(inner) > glMaxPacket {
		return
	}
	frame := make([]byte, 12+len(inner))
	frame[0], frame[1], frame[2], frame[3] = 'P', 'L', 0x01, glPktRelayData
	copy(frame[4:12], t.sid[:])
	copy(frame[12:], inner)

	t.mu.RLock()
	tcpConn := t.tcpConn
	relayUDP := t.relayUDPAddr
	t.mu.RUnlock()

	if tcpConn != nil {
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(frame)))
		t.tcpMu.Lock()
		_ = tcpConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
		_, _ = tcpConn.Write(hdr[:])
		_, _ = tcpConn.Write(frame)
		t.tcpMu.Unlock()
		return
	}
	if relayUDP != nil {
		_, _ = t.extV4.WriteToUDP(frame, relayUDP)
	}
}

func (t *mobileP2PTunnel) sendDiscoOverRelay(requestReply bool) {
	if t.policy == "relay_only" || t.policy == "p2p_only" {
		return
	}
	t.mu.Lock()
	if requestReply && time.Since(t.lastDiscoSent) < 2*time.Second {
		t.mu.Unlock()
		return
	}
	t.lastDiscoSent = time.Now()
	obsStun := t.status.ObservedStun
	obsStun2 := t.observedStun2
	natType := t.natType
	t.mu.Unlock()

	msg := glDiscoMsg{
		Stun:  obsStun,
		Stun2: obsStun2,
		Nat:   natType,
		IPv6:  t.discoverGlobalV6(),
		LAN:   t.discoverLocalV4(),
		Reply: requestReply,
	}
	if payload := glBuildDiscoPayload(msg); payload != nil {
		t.sendRelayInner(payload)
	}
}

func (t *mobileP2PTunnel) handleDiscoMsg(msg *glDiscoMsg) {
	if msg == nil || t.policy == "relay_only" {
		return
	}
	peerNat := strings.TrimSpace(msg.Nat)
	if peerNat == "" && msg.Stun != "" && msg.Stun2 != "" {
		peerNat = glClassifyNAT(msg.Stun, msg.Stun2)
	}

	var peerV4 *net.UDPAddr
	t.mu.Lock()
	if peerNat != "" {
		t.peerNat = peerNat
	}
	selfNat := t.natType
	hardLogged := t.hardSymLogged
	if selfNat == glNatSymmetric && peerNat == glNatSymmetric && !hardLogged {
		t.hardSymLogged = true
	}
	if msg.Stun != "" {
		if a, err := net.ResolveUDPAddr("udp4", strings.TrimSpace(msg.Stun)); err == nil {
			t.gwStunAddr = a
			peerV4 = a
		}
	}
	if len(msg.IPv6) > 0 {
		t.gwV6Addrs = nil
		for _, raw := range msg.IPv6 {
			if a, err := net.ResolveUDPAddr("udp6", strings.TrimSpace(raw)); err == nil {
				t.gwV6Addrs = append(t.gwV6Addrs, a)
			}
		}
	}
	if len(msg.LAN) > 0 {
		t.gwLanAddrs = nil
		for _, raw := range msg.LAN {
			if a, err := net.ResolveUDPAddr("udp4", strings.TrimSpace(raw)); err == nil {
				t.gwLanAddrs = append(t.gwLanAddrs, a)
			}
		}
	}
	t.mu.Unlock()

	if t.logFn != nil {
		t.logFn("[GoLan-P2P] %s disco rx: stun=%q nat=%q(self=%q) ipv6=%d lan=%d reply=%v",
			t.spec.Tag, msg.Stun, peerNat, selfNat, len(msg.IPv6), len(msg.LAN), msg.Reply)
	}

	if msg.Reply {
		t.sendDiscoOverRelay(false)
	}
	// 1. Standard dual-stack V4<->V4 + V6<->V6 burst
	t.launchPunchBurst()

	// 2. Tailscale-style Birthday Paradox P2P for asymmetric Symmetric<->Cone NAT
	if peerV4 != nil && peerV4.IP != nil {
		if selfNat == glNatCone && glIsSymmetricNAT(peerNat) {
			t.launchBirthdaySpray(peerV4.IP, peerV4.Port, peerNat == glNatSymmetricSeq)
		} else if glIsSymmetricNAT(selfNat) && peerNat == glNatCone {
			t.launchBirthdaySockets(peerV4, glBirthdayMobileSockets)
		} else if selfNat == glNatSymmetric && peerNat == glNatSymmetric && !hardLogged && t.logFn != nil {
			t.logFn("[GoLan-P2P] %s both ends behind Hard Symmetric NAT; relying on IPv6 or TCP-TLS/UDP Relay", t.spec.Tag)
		}
	}
}

func (t *mobileP2PTunnel) launchBirthdaySpray(peerIP net.IP, peerStunPort int, seqHint bool) {
	v4 := peerIP.To4()
	if v4 == nil || t.policy == "relay_only" {
		return
	}
	t.mu.Lock()
	if t.birthdayRunning || time.Since(t.lastBirthdayAt) < 25*time.Second {
		t.mu.Unlock()
		return
	}
	if time.Since(t.lastDirectV6) < 12*time.Second || time.Since(t.lastDirectV4) < 12*time.Second {
		t.mu.Unlock()
		return
	}
	t.birthdayRunning = true
	t.lastBirthdayAt = time.Now()
	t.mu.Unlock()

	go func() {
		defer func() {
			t.mu.Lock()
			t.birthdayRunning = false
			t.mu.Unlock()
		}()
		punch := glBuildClientPunch(glPktP2PPunch, t.sid)
		exclude := 0
		if v4.IsLoopback() {
			if la, ok := t.extV4.LocalAddr().(*net.UDPAddr); ok && la != nil {
				exclude = la.Port
			}
		}
		if t.logFn != nil {
			t.logFn("[GoLan-P2P] %s Birthday spray (Cone->Symmetric) toward %s (seq=%v)", t.spec.Tag, v4.String(), seqHint)
		}
		if seqHint && peerStunPort > 1024 && !v4.IsLoopback() {
			for delta := -16; delta <= 48; delta++ {
				p := peerStunPort + delta
				if p > 1024 && p <= 65535 {
					_, _ = t.extV4.WriteToUDP(punch[:], &net.UDPAddr{IP: v4, Port: p})
				}
			}
		}
		for wave := 0; wave < 2; wave++ {
			ports := glRandomUniquePorts(glBirthdaySprayPerWave, exclude)
			for i, port := range ports {
				if i%16 == 0 {
					t.mu.RLock()
					direct := time.Since(t.lastDirectV6) < 10*time.Second || time.Since(t.lastDirectV4) < 10*time.Second
					t.mu.RUnlock()
					if direct {
						return
					}
					select {
					case <-t.stopCh:
						return
					case <-time.After(8 * time.Millisecond):
					}
				}
				_, _ = t.extV4.WriteToUDP(punch[:], &net.UDPAddr{IP: v4, Port: port})
			}
			select {
			case <-t.stopCh:
				return
			case <-time.After(350 * time.Millisecond):
			}
		}
	}()
}

func (t *mobileP2PTunnel) launchBirthdaySockets(peerConeAddr *net.UDPAddr, count int) {
	if peerConeAddr == nil || peerConeAddr.IP == nil || peerConeAddr.IP.To4() == nil || peerConeAddr.Port <= 0 || t.policy == "relay_only" {
		return
	}
	if count <= 0 || count > glBirthdayMobileSockets {
		count = glBirthdayMobileSockets
	}
	t.mu.Lock()
	if t.birthdayRunning || time.Since(t.lastBirthdayAt) < 25*time.Second {
		t.mu.Unlock()
		return
	}
	if time.Since(t.lastDirectV6) < 12*time.Second || time.Since(t.lastDirectV4) < 12*time.Second {
		t.mu.Unlock()
		return
	}
	t.birthdayRunning = true
	t.lastBirthdayAt = time.Now()
	t.mu.Unlock()

	go func() {
		defer func() {
			t.mu.Lock()
			t.birthdayRunning = false
			t.mu.Unlock()
		}()

		bindAddr := "0.0.0.0:0"
		if peerConeAddr.IP.IsLoopback() {
			bindAddr = "127.0.0.1:0"
		}
		socks := make([]*net.UDPConn, 0, count)
		for i := 0; i < count; i++ {
			// Keep probe buffers compact (64 KiB) to stay well within iOS 50MB Jetsam limit
			c, err := glListenProtectedUDPWithBuf("udp4", bindAddr, t.protectFn, 64*1024)
			if err != nil {
				break
			}
			socks = append(socks, c)
		}
		if len(socks) == 0 {
			return
		}
		if t.logFn != nil {
			t.logFn("[GoLan-P2P] %s Birthday sockets (Symmetric->Cone) opened %d protected sockets toward %s",
				t.spec.Tag, len(socks), peerConeAddr.String())
		}

		type bdayWin struct {
			sock    *net.UDPConn
			src     *net.UDPAddr
			pktType byte
		}
		winCh := make(chan bdayWin, 1)
		var won atomic.Bool
		var wg sync.WaitGroup
		punch := glBuildClientPunch(glPktP2PPunch, t.sid)
		deadline := time.Now().Add(3500 * time.Millisecond)

		for _, s := range socks {
			wg.Add(1)
			go func(c *net.UDPConn) {
				defer wg.Done()
				_ = c.SetReadDeadline(deadline)
				buf := make([]byte, 256)
				for {
					n, src, err := c.ReadFromUDP(buf)
					if err != nil {
						return
					}
					if src == nil || !src.IP.Equal(peerConeAddr.IP) {
						continue
					}
					if n >= 12 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 &&
						(buf[3] == glPktP2PPunch || buf[3] == glPktP2PPunchOK) &&
						bytes.Equal(buf[4:12], t.sid[:]) {
						if n >= 13 && buf[12] == glPunchRoleClient {
							continue
						}
						if won.CompareAndSwap(false, true) {
							winCh <- bdayWin{sock: c, src: src, pktType: buf[3]}
						}
						return
					}
				}
			}(s)
		}

		var winner *bdayWin
		for wave := 0; wave < 2 && winner == nil; wave++ {
			for i, s := range socks {
				if won.Load() {
					break
				}
				_, _ = s.WriteToUDP(punch[:], peerConeAddr)
				if i%16 == 15 {
					select {
					case <-t.stopCh:
						goto cleanup
					case w := <-winCh:
						winner = &w
						goto cleanup
					case <-time.After(4 * time.Millisecond):
					}
				}
			}
			if won.Load() {
				break
			}
			select {
			case <-t.stopCh:
				goto cleanup
			case w := <-winCh:
				winner = &w
				goto cleanup
			case <-time.After(300 * time.Millisecond):
			}
		}

	cleanup:
		if winner == nil {
			select {
			case w := <-winCh:
				winner = &w
			case <-t.stopCh:
			case <-time.After(3200 * time.Millisecond):
			}
		}

		for _, s := range socks {
			if winner != nil && s == winner.sock {
				continue
			}
			_ = s.Close()
		}
		wg.Wait()

		if winner == nil {
			return
		}
		_ = winner.sock.SetReadDeadline(time.Time{})
		_ = winner.sock.SetReadBuffer(2 * 1024 * 1024)
		_ = winner.sock.SetWriteBuffer(2 * 1024 * 1024)

		ack := glBuildClientPunch(glPktP2PPunchOK, t.sid)
		_, _ = winner.sock.WriteToUDP(ack[:], winner.src)
		if winner.pktType == glPktP2PPunch {
			rev := glBuildClientPunch(glPktP2PPunch, t.sid)
			_, _ = winner.sock.WriteToUDP(rev[:], winner.src)
		}
		t.recordDirectHitWithSock(winner.src, false, winner.sock)
		go t.birthdayReadLoop(winner.sock)
	}()
}

func (t *mobileP2PTunnel) birthdayReadLoop(sock *net.UDPConn) {
	buf := make([]byte, glMaxPacket+64)
	for {
		n, src, err := sock.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-t.stopCh:
				return
			default:
				if errors.Is(err, net.ErrClosed) {
					return
				}
				t.mu.RLock()
				stillMine := t.birthdayV4 == sock
				t.mu.RUnlock()
				if !stillMine {
					return
				}
				continue
			}
		}
		if n >= 4 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 {
			switch buf[3] {
			case glPktP2PPunch:
				if n >= 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					if n >= 13 && buf[12] == glPunchRoleClient {
						continue
					}
					ack := glBuildClientPunch(glPktP2PPunchOK, t.sid)
					_, _ = sock.WriteToUDP(ack[:], src)
					t.mu.Lock()
					if t.birthdayV4 == sock {
						t.directV4 = src
						t.lastDirectV4 = time.Now()
					}
					t.mu.Unlock()
				}
			case glPktP2PPunchOK:
				if n >= 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					if n >= 13 && buf[12] == glPunchRoleClient {
						continue
					}
					t.recordDirectHitWithSock(src, false, sock)
				}
			}
			continue
		}
		if glIsLikelyWireGuard(buf[:n]) || (n >= 16 && t.isKnownDirectPeer(src, false)) {
			t.recordDirectHitWithSock(src, false, sock)
			t.mu.RLock()
			dst := t.wgClientAddr
			t.mu.RUnlock()
			if dst != nil {
				_, _ = t.localWG.WriteToUDP(buf[:n], dst)
			}
		}
	}
}

func (t *mobileP2PTunnel) launchPunchBurst() {
	if t.policy == "relay_only" {
		return
	}
	t.mu.Lock()
	if t.punching {
		t.mu.Unlock()
		return
	}
	t.punching = true
	t.mu.Unlock()

	go func() {
		defer func() {
			t.mu.Lock()
			t.punching = false
			t.mu.Unlock()
		}()
		punch := glBuildClientPunch(glPktP2PPunch, t.sid)

		for round := 0; round < 6; round++ {
			t.mu.RLock()
			alreadyDirect := time.Since(t.lastDirectV6) < 10*time.Second || time.Since(t.lastDirectV4) < 10*time.Second
			t.mu.RUnlock()
			if alreadyDirect && round >= 2 {
				return
			}
			t.sendPunchesOnly(punch[:], true)
			select {
			case <-t.stopCh:
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}()
}

func (t *mobileP2PTunnel) localReadLoop() {
	buf := make([]byte, glMaxPacket)
	frame := make([]byte, glMaxPacket+16)
	for {
		n, src, err := t.localWG.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-t.stopCh:
				return
			default:
				continue
			}
		}
		if n == 0 {
			continue
		}
		now := time.Now()
		t.mu.Lock()
		t.wgClientAddr = src
		t.status.LastActivityUnix = now.Unix()
		v6Fresh := t.directV6 != nil && now.Sub(t.lastDirectV6) < 22*time.Second
		v4Fresh := t.directV4 != nil && now.Sub(t.lastDirectV4) < 22*time.Second
		v6Addr := t.directV6
		v4Addr := t.directV4
		bdayV4 := t.birthdayV4
		viaBday := t.directViaBday
		pubAddr := t.gwDirectAddr
		relayUDP := t.relayUDPAddr
		tcpConn := t.tcpConn
		t.mu.Unlock()

		// Priority: Same-LAN IPv4 > IPv6 P2P > IPv4 P2P (including Birthday winning socket) > Relay
		if t.policy != "relay_only" && v4Fresh && glIsPrivateIPv4(v4Addr.IP) {
			if viaBday && bdayV4 != nil {
				_, _ = bdayV4.WriteToUDP(buf[:n], v4Addr)
			} else {
				_, _ = t.extV4.WriteToUDP(buf[:n], v4Addr)
			}
			continue
		}
		if t.policy != "relay_only" && v6Fresh && t.extV6 != nil {
			_, _ = t.extV6.WriteToUDP(buf[:n], v6Addr)
			continue
		}
		if t.policy != "relay_only" && v4Fresh {
			if viaBday && bdayV4 != nil {
				_, _ = bdayV4.WriteToUDP(buf[:n], v4Addr)
			} else {
				_, _ = t.extV4.WriteToUDP(buf[:n], v4Addr)
			}
			continue
		}
		if t.policy != "relay_only" && pubAddr != nil {
			if pubAddr.IP.To4() != nil {
				_, _ = t.extV4.WriteToUDP(buf[:n], pubAddr)
			} else if t.extV6 != nil {
				_, _ = t.extV6.WriteToUDP(buf[:n], pubAddr)
			}
			if t.policy == "p2p_only" {
				continue
			}
		}
		if t.policy == "p2p_only" {
			continue
		}
		if 12+n > glMaxPacket {
			continue
		}
		frame[0], frame[1], frame[2], frame[3] = 'P', 'L', 0x01, glPktRelayData
		copy(frame[4:12], t.sid[:])
		copy(frame[12:12+n], buf[:n])
		total := 12 + n
		if tcpConn != nil {
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], uint16(total))
			t.tcpMu.Lock()
			_ = tcpConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			_, _ = tcpConn.Write(hdr[:])
			_, _ = tcpConn.Write(frame[:total])
			t.tcpMu.Unlock()
		} else if relayUDP != nil {
			_, _ = t.extV4.WriteToUDP(frame[:total], relayUDP)
		}
	}
}

func (t *mobileP2PTunnel) extReadLoop(sock *net.UDPConn, isV6 bool) {
	buf := make([]byte, glMaxPacket+64)
	selfPort := 0
	if la, ok := sock.LocalAddr().(*net.UDPAddr); ok && la != nil {
		selfPort = la.Port
	}
	for {
		n, src, err := sock.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-t.stopCh:
				return
			default:
				continue
			}
		}
		// Self-loop / NAT hairpin guard
		if src != nil {
			if src.IP.IsLoopback() && src.Port == selfPort {
				continue
			}
			t.mu.RLock()
			obsStun := t.status.ObservedStun
			t.mu.RUnlock()
			if obsStun != "" && src.String() == obsStun {
				continue
			}
		}
		if n >= 4 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 {
			switch buf[3] {
			case glPktStunResp:
				if !isV6 && n >= 15 {
					ipLen := int(buf[12])
					if (ipLen == 4 || ipLen == 16) && n >= 13+ipLen+2 {
						ip := net.IP(buf[13 : 13+ipLen])
						port := binary.BigEndian.Uint16(buf[13+ipLen : 15+ipLen])
						obs := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
						t.mu.Lock()
						isStun2 := t.stun2UDPAddr != nil && src != nil &&
							src.Port == t.stun2UDPAddr.Port && src.IP.Equal(t.stun2UDPAddr.IP)
						var changed1, natChanged bool
						var newNat, s1, s2 string
						if isStun2 {
							t.observedStun2 = obs
						} else {
							changed1 = t.status.ObservedStun != obs
							t.status.ObservedStun = obs
						}
						prevNat := t.natType
						if t.status.ObservedStun != "" && t.observedStun2 != "" {
							t.natType = glClassifyNAT(t.status.ObservedStun, t.observedStun2)
						}
						natChanged = t.natType != "" && t.natType != prevNat
						newNat, s1, s2 = t.natType, t.status.ObservedStun, t.observedStun2
						bound := t.udpRelayBound || t.tcpConn != nil
						directAlive := time.Since(t.lastDirectV6) < 22*time.Second || time.Since(t.lastDirectV4) < 22*time.Second
						t.mu.Unlock()
						if changed1 && t.logFn != nil {
							t.logFn("[GoLan-P2P] %s STUN observed %s", t.spec.Tag, obs)
						}
						if natChanged && t.logFn != nil {
							t.logFn("[GoLan-P2P] %s NAT classified: %s (stun1=%s stun2=%s)", t.spec.Tag, newNat, s1, s2)
						}
						if (changed1 || natChanged) && bound && !directAlive && t.policy != "relay_only" {
							go t.sendDiscoOverRelay(true)
						}
					}
				}
			case glPktRelayBound:
				if n >= 13 && bytes.Equal(buf[5:13], t.sid[:]) {
					changed := false
					wasBound := false
					t.mu.Lock()
					wasBound = t.udpRelayBound
					t.udpRelayBound = true
					t.lastUDPPong = time.Now()
					t.missedUDPPongs = 0
					t.status.LastActivityUnix = time.Now().Unix()
					if t.status.TransportMode == "connecting" || t.status.TransportMode == "idle" {
						t.status.TransportMode = "relay_udp"
						if t.relayUDPAddr != nil {
							t.status.PeerAddr = t.relayUDPAddr.String()
						}
						changed = true
					}
					directAlive := time.Since(t.lastDirectV6) < 22*time.Second || time.Since(t.lastDirectV4) < 22*time.Second
					t.mu.Unlock()
					if changed && t.onChange != nil {
						t.onChange()
					}
					// Immediately trigger Relay -> P2P in-band candidate exchange!
					if !wasBound && !directAlive && t.policy != "relay_only" {
						go func() {
							time.Sleep(180 * time.Millisecond)
							t.sendDiscoOverRelay(true)
						}()
					}
				}
			case glPktP2PPunch:
				if n >= 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					if n >= 13 && buf[12] == glPunchRoleClient {
						continue
					}
					ack := glBuildClientPunch(glPktP2PPunchOK, t.sid)
					_, _ = sock.WriteToUDP(ack[:], src)

					// Refresh existing direct keepalive or fire a reverse Punch to verify bidirectional path
					t.mu.Lock()
					sameV4 := !isV6 && t.directV4 != nil && t.directV4.Port == src.Port && t.directV4.IP.Equal(src.IP)
					sameV6 := isV6 && t.directV6 != nil && t.directV6.Port == src.Port && t.directV6.IP.Equal(src.IP)
					if sameV4 {
						t.lastDirectV4 = time.Now()
					} else if sameV6 {
						t.lastDirectV6 = time.Now()
					}
					needRev := (!sameV4 && !sameV6) || time.Since(t.lastPunchSent) > 2*time.Second
					if needRev {
						t.lastPunchSent = time.Now()
					}
					t.mu.Unlock()
					if needRev {
						rev := glBuildClientPunch(glPktP2PPunch, t.sid)
						_, _ = sock.WriteToUDP(rev[:], src)
					}
				}
			case glPktP2PPunchOK:
				if n >= 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					if n >= 13 && buf[12] == glPunchRoleClient {
						continue
					}
					t.recordDirectHit(src, isV6)
				}
			case glPktRelayData:
				if n > 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					inner := buf[12:n]
					if msg, ok := glParseDiscoPayload(inner); ok {
						t.handleDiscoMsg(msg)
						continue
					}
					changed := false
					t.mu.Lock()
					dst := t.wgClientAddr
					t.status.LastActivityUnix = time.Now().Unix()
					directAlive := time.Since(t.lastDirectV6) < 22*time.Second || time.Since(t.lastDirectV4) < 22*time.Second
					if !directAlive && t.status.TransportMode != "relay_udp" {
						t.status.TransportMode = "relay_udp"
						t.status.PeerAddr = src.String()
						changed = true
					}
					t.mu.Unlock()
					if dst != nil {
						_, _ = t.localWG.WriteToUDP(inner, dst)
					}
					if changed && t.onChange != nil {
						t.onChange()
					}
				}
			case glPktRelayPong:
				t.mu.Lock()
				t.lastUDPPong = time.Now()
				t.missedUDPPongs = 0
				t.status.LastActivityUnix = time.Now().Unix()
				t.mu.Unlock()
			}
			continue
		}
		// Raw WireGuard packet via direct/P2P (strictly validate WireGuard header or known peer)
		if glIsLikelyWireGuard(buf[:n]) || (n >= 16 && t.isKnownDirectPeer(src, isV6)) {
			t.recordDirectHit(src, isV6)
			t.mu.RLock()
			dst := t.wgClientAddr
			t.mu.RUnlock()
			if dst != nil {
				_, _ = t.localWG.WriteToUDP(buf[:n], dst)
			}
		}
	}
}

func (t *mobileP2PTunnel) isKnownDirectPeer(src *net.UDPAddr, isV6 bool) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !isV6 && t.directV4 != nil && t.directV4.Port == src.Port && t.directV4.IP.Equal(src.IP) {
		return true
	}
	if isV6 && t.directV6 != nil && t.directV6.Port == src.Port && t.directV6.IP.Equal(src.IP) {
		return true
	}
	if t.gwDirectAddr != nil && t.gwDirectAddr.Port == src.Port && t.gwDirectAddr.IP.Equal(src.IP) {
		return true
	}
	if t.gwStunAddr != nil && t.gwStunAddr.Port == src.Port && t.gwStunAddr.IP.Equal(src.IP) {
		return true
	}
	return false
}

func (t *mobileP2PTunnel) recordDirectHit(src *net.UDPAddr, isV6 bool) {
	t.recordDirectHitWithSock(src, isV6, nil)
}

func (t *mobileP2PTunnel) recordDirectHitWithSock(src *net.UDPAddr, isV6 bool, bdaySock *net.UDPConn) {
	var oldBday *net.UDPConn
	t.mu.Lock()
	now := time.Now()
	t.status.LastActivityUnix = now.Unix()
	mode := "p2p_udp"
	if !isV6 && glIsPrivateIPv4(src.IP) {
		mode = "direct_lan"
	} else if t.gwDirectAddr != nil && t.gwDirectAddr.Port == src.Port && t.gwDirectAddr.IP.Equal(src.IP) {
		mode = "direct_public"
	} else if isV6 {
		mode = "p2p_ipv6"
	}
	if isV6 {
		t.directV6 = src
		t.lastDirectV6 = now
		// Higher-tier IPv6 direct makes any ephemeral IPv4 birthday socket unnecessary
		if t.birthdayV4 != nil {
			oldBday = t.birthdayV4
			t.birthdayV4 = nil
			t.directViaBday = false
		}
	} else {
		// Don't overwrite a fresh same-LAN direct_lan with an external STUN/Birthday address
		keepLAN := t.directV4 != nil && glIsPrivateIPv4(t.directV4.IP) && now.Sub(t.lastDirectV4) < 22*time.Second && !glIsPrivateIPv4(src.IP)
		if !keepLAN {
			t.directV4 = src
			t.lastDirectV4 = now
			if bdaySock != nil {
				if t.birthdayV4 != nil && t.birthdayV4 != bdaySock {
					oldBday = t.birthdayV4
				}
				t.birthdayV4 = bdaySock
				t.directViaBday = true
			} else if t.birthdayV4 != nil {
				oldBday = t.birthdayV4
				t.birthdayV4 = nil
				t.directViaBday = false
			}
		} else if bdaySock != nil && t.birthdayV4 != bdaySock {
			oldBday = bdaySock
		}
	}
	changed := t.status.TransportMode != mode
	t.status.TransportMode = mode
	t.status.PeerAddr = src.String()
	t.mu.Unlock()
	if oldBday != nil {
		_ = oldBday.Close()
	}
	if changed {
		if t.logFn != nil {
			t.logFn("[GoLan-P2P] %s upgraded to %s (%s)", t.spec.Tag, mode, src.String())
		}
		if t.onChange != nil {
			t.onChange()
		}
	}
}

func (t *mobileP2PTunnel) controlLoop() {
	punch := glBuildClientPunch(glPktP2PPunch, t.sid)

	var ping [12]byte
	ping[0], ping[1], ping[2], ping[3] = 'P', 'L', 0x01, glPktRelayPing
	copy(ping[4:12], t.sid[:])

	// 1. Immediately bind UDP relay (if allowed) AND send STUN + initial P2P punch in parallel
	//    so traffic flows within ~150ms ("Relay first -> auto-upgrade to P2P Direct").
	if t.policy != "p2p_only" {
		t.sendUDPRelayBind()
		go func() {
			select {
			case <-t.stopCh:
				return
			case <-time.After(3 * time.Second):
				t.maybeStartTCPFallback(false, "UDP blocked")
			}
		}()
	}

	if t.policy != "relay_only" {
		t.sendStunAndPunches(punch[:])
		select {
		case <-t.stopCh:
			return
		case <-time.After(350 * time.Millisecond):
		}
		// Trigger both in-band Relay Disco (zero DNS/HTTP!) and HTTP /api/golan/signal in parallel
		if t.policy != "p2p_only" {
			t.sendDiscoOverRelay(true)
		}
		go t.exchangeSignal()
		t.launchPunchBurst()
	}

	// 10s maintenance loop: 10s P2P NAT keepalive & UDP-loss monitor; 20s Relay -> P2P automatic upgrade retry
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	tickCount := 0
	for {
		select {
		case <-t.stopCh:
			return
		case <-ticker.C:
			tickCount++
			t.mu.RLock()
			directAlive := time.Since(t.lastDirectV6) < 22*time.Second || time.Since(t.lastDirectV4) < 22*time.Second
			needRenew := time.Now().Unix()+180 >= t.ticketExpires
			hasTCP := t.tcpConn != nil
			relayUDP := t.relayUDPAddr
			udpBound := t.udpRelayBound
			v6 := t.directV6
			v4 := t.directV4
			bdayV4 := t.birthdayV4
			viaBday := t.directViaBday
			lastPing := t.lastUDPPing
			lastPong := t.lastUDPPong
			t.mu.RUnlock()

			if directAlive && t.policy != "relay_only" {
				if v6 != nil && t.extV6 != nil {
					_, _ = t.extV6.WriteToUDP(punch[:], v6)
				}
				if v4 != nil {
					if viaBday && bdayV4 != nil {
						_, _ = bdayV4.WriteToUDP(punch[:], v4)
					} else {
						_, _ = t.extV4.WriteToUDP(punch[:], v4)
					}
				}
			}
			// Every 20s while still on Relay (or when ticket needs renewal): re-probe dual-port STUN + in-band Disco + signal
			if needRenew || (!directAlive && t.policy != "relay_only" && tickCount%2 == 0) {
				if t.policy != "relay_only" {
					t.sendStunAndPunches(punch[:])
					if t.policy != "p2p_only" {
						t.sendDiscoOverRelay(true)
					}
				}
				go t.exchangeSignal()
			}
			// Monitor UDP relay health every 10s; 2 consecutive missed pongs -> TCP-TLS 1.3 BBR failover!
			if !directAlive && t.policy != "p2p_only" {
				if hasTCP {
					if tickCount%2 == 0 {
						t.mu.RLock()
						c := t.tcpConn
						t.mu.RUnlock()
						if c != nil {
							var hdr [2]byte
							binary.BigEndian.PutUint16(hdr[:], uint16(len(ping)))
							t.tcpMu.Lock()
							_ = c.SetWriteDeadline(time.Now().Add(3 * time.Second))
							_, _ = c.Write(hdr[:])
							_, _ = c.Write(ping[:])
							t.tcpMu.Unlock()
						}
					}
				} else {
					triggerLossTCP := false
					if udpBound && relayUDP != nil {
						t.mu.Lock()
						if !lastPing.IsZero() && lastPong.Before(lastPing) && time.Since(lastPing) >= 9*time.Second {
							t.missedUDPPongs++
							if t.missedUDPPongs >= 2 {
								triggerLossTCP = true
							}
						}
						t.lastUDPPing = time.Now()
						t.mu.Unlock()
						_, _ = t.extV4.WriteToUDP(ping[:], relayUDP)
					}
					if tickCount%2 == 0 {
						t.sendUDPRelayBind()
					}
					if triggerLossTCP {
						go t.maybeStartTCPFallback(true, "high UDP relay loss (TCP-TLS 1.3 BBR)")
					} else if !udpBound && tickCount%2 == 0 {
						go t.maybeStartTCPFallback(false, "UDP blocked")
					}
				}
			}
		}
	}
}

func (t *mobileP2PTunnel) sendStunAndPunches(punch []byte) {
	t.mu.RLock()
	relayUDP := t.relayUDPAddr
	stun2UDP := t.stun2UDPAddr
	stunPkt := t.stunTicket
	t.mu.RUnlock()
	if len(stunPkt) == 44 {
		if relayUDP != nil {
			_, _ = t.extV4.WriteToUDP(stunPkt, relayUDP)
		}
		if stun2UDP != nil {
			_, _ = t.extV4.WriteToUDP(stunPkt, stun2UDP)
		}
	}
	t.sendPunchesOnly(punch, false)
}

func (t *mobileP2PTunnel) sendPunchesOnly(punch []byte, sprayAdjacent bool) {
	t.mu.RLock()
	pubAddr := t.gwDirectAddr
	v6List := append([]*net.UDPAddr(nil), t.gwV6Addrs...)
	lanList := append([]*net.UDPAddr(nil), t.gwLanAddrs...)
	stunAddr := t.gwStunAddr
	obsStun := t.status.ObservedStun
	t.mu.RUnlock()

	selfV4Port := 0
	if la, ok := t.extV4.LocalAddr().(*net.UDPAddr); ok && la != nil {
		selfV4Port = la.Port
	}

	for _, a := range lanList {
		if !(a.IP.IsLoopback() && a.Port == selfV4Port) {
			_, _ = t.extV4.WriteToUDP(punch, a)
		}
	}
	if pubAddr != nil {
		if pubAddr.IP.To4() != nil {
			_, _ = t.extV4.WriteToUDP(punch, pubAddr)
		} else if t.extV6 != nil {
			_, _ = t.extV6.WriteToUDP(punch, pubAddr)
		}
	}
	if t.extV6 != nil {
		for _, a := range v6List {
			_, _ = t.extV6.WriteToUDP(punch, a)
		}
	}
	if stunAddr != nil {
		if obsStun == "" || stunAddr.String() != obsStun {
			_, _ = t.extV4.WriteToUDP(punch, stunAddr)
		}
		if sprayAdjacent && !stunAddr.IP.IsLoopback() && stunAddr.Port > 1024 {
			for _, delta := range []int{-2, -1, 1, 2, 3, 4} {
				p := stunAddr.Port + delta
				if p > 1024 && p <= 65535 {
					cand := &net.UDPAddr{IP: stunAddr.IP, Port: p}
					if obsStun == "" || cand.String() != obsStun {
						_, _ = t.extV4.WriteToUDP(punch, cand)
					}
				}
			}
		}
	}
}

func (t *mobileP2PTunnel) sendUDPRelayBind() {
	t.mu.RLock()
	relayUDP := t.relayUDPAddr
	ticket := t.relayTicket
	t.mu.RUnlock()
	if relayUDP != nil && len(ticket) == 37 {
		_, _ = t.extV4.WriteToUDP(ticket, relayUDP)
	}
}

func (t *mobileP2PTunnel) discoverGlobalV6() []string {
	if t.extV6 == nil {
		return nil
	}
	port := t.extV6.LocalAddr().(*net.UDPAddr).Port
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagUp) == 0 || (ifc.Flags&net.FlagLoopback) != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP.To4() != nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
				cand := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
				if _, dup := seen[cand]; dup {
					continue
				}
				seen[cand] = struct{}{}
				out = append(out, cand)
				if len(out) >= 4 {
					return out
				}
			}
		}
	}
	return out
}

func (t *mobileP2PTunnel) discoverLocalV4() []string {
	if t.extV4 == nil {
		return nil
	}
	port := t.extV4.LocalAddr().(*net.UDPAddr).Port
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	seen := make(map[string]struct{}, 4)
	var out []string
	for _, ifc := range ifaces {
		if (ifc.Flags&net.FlagUp) == 0 || (ifc.Flags&net.FlagLoopback) != 0 {
			continue
		}
		lname := strings.ToLower(ifc.Name)
		if strings.HasPrefix(lname, "utun") || strings.HasPrefix(lname, "tun") ||
			strings.HasPrefix(lname, "wg") || strings.HasPrefix(lname, "lo") ||
			strings.HasPrefix(lname, "pdp_ip") || strings.HasPrefix(lname, "rmnet") {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			v4 := ipNet.IP.To4()
			if v4 == nil || !glIsPrivateIPv4(v4) {
				continue
			}
			// Skip sing-box TUN 172.19.x.x
			if v4[0] == 172 && v4[1] == 19 {
				continue
			}
			cand := net.JoinHostPort(v4.String(), fmt.Sprintf("%d", port))
			if _, dup := seen[cand]; dup {
				continue
			}
			seen[cand] = struct{}{}
			out = append(out, cand)
			if len(out) >= 4 {
				return out
			}
		}
	}
	return out
}

func (t *mobileP2PTunnel) exchangeSignal() {
	srv := strings.TrimRight(strings.TrimSpace(t.spec.ManagedServer), "/")
	if srv == "" || t.spec.DeviceCode == "" || t.spec.LicenseKey == "" {
		return
	}
	t.mu.RLock()
	obsStun := t.status.ObservedStun
	t.mu.RUnlock()

	payload, _ := json.Marshal(map[string]any{
		"device_code":          t.spec.DeviceCode,
		"device_id":            t.spec.DeviceID,
		"license_key":          t.spec.LicenseKey,
		"client_wg_public_key": t.spec.ClientWgPublicKey,
		"client_ipv6_addrs":    t.discoverGlobalV6(),
		"client_stun_addr":     obsStun,
	})
	dialer := &net.Dialer{
		Timeout:  5 * time.Second,
		Resolver: glProtectedResolver(t.protectFn),
		Control: func(_, _ string, c syscall.RawConn) error {
			if t.protectFn == nil {
				return nil
			}
			_ = c.Control(func(fd uintptr) {
				t.protectFn(int32(fd))
			})
			return nil
		},
	}
	hc := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			DialContext: dialer.DialContext,
		},
	}
	req, err := http.NewRequest(http.MethodPost, srv+"/api/golan/signal", bytes.NewReader(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request-Source", "prism-app")
	resp, err := hc.Do(req)
	if err != nil {
		if t.logFn != nil {
			t.logFn("[GoLan-P2P] %s signal failed: %v", t.spec.Tag, err)
		}
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var body struct {
		GatewayOnline    bool     `json:"gateway_online"`
		GatewayIPv6Addrs []string `json:"gateway_ipv6_addrs"`
		GatewayStunAddr  string   `json:"gateway_stun_addr"`
		RelayBindTicket  string   `json:"relay_bind_ticket"`
		TicketExpiresAt  int64    `json:"ticket_expires_at"`
	}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return
	}
	t.mu.Lock()
	t.status.GatewayOnline = body.GatewayOnline
	if len(body.GatewayIPv6Addrs) > 0 {
		t.gwV6Addrs = nil
		for _, raw := range body.GatewayIPv6Addrs {
			if a, err := net.ResolveUDPAddr("udp6", strings.TrimSpace(raw)); err == nil {
				t.gwV6Addrs = append(t.gwV6Addrs, a)
			}
		}
	}
	if body.GatewayStunAddr != "" {
		if a, err := net.ResolveUDPAddr("udp4", strings.TrimSpace(body.GatewayStunAddr)); err == nil {
			t.gwStunAddr = a
		}
	}
	if body.RelayBindTicket != "" {
		if raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(body.RelayBindTicket)); err == nil && len(raw) == 37 {
			t.relayTicket = raw
		}
	}
	if body.TicketExpiresAt > 0 {
		t.ticketExpires = body.TicketExpiresAt
	}
	t.mu.Unlock()
}

func (t *mobileP2PTunnel) maybeStartTCPFallback(forceOnLoss bool, reason string) {
	t.mu.Lock()
	directAlive := time.Since(t.lastDirectV6) < 22*time.Second || time.Since(t.lastDirectV4) < 22*time.Second
	if directAlive || (!forceOnLoss && t.udpRelayBound) || t.tcpConn != nil || t.tcpConnecting || len(t.relayTicket) != 37 || t.spec.RelayTCPServer == "" {
		t.mu.Unlock()
		return
	}
	t.tcpConnecting = true
	ticket := append([]byte(nil), t.relayTicket...)
	tcpServer := t.spec.RelayTCPServer
	relayIP := strings.TrimSpace(t.spec.RelayIP)
	t.mu.Unlock()

	host, port, _ := net.SplitHostPort(tcpServer)
	if port == "" {
		port = "34781"
	}
	dialTarget := tcpServer
	if relayIP != "" {
		dialTarget = net.JoinHostPort(relayIP, port)
	}
	dialer := &net.Dialer{
		Timeout:  6 * time.Second,
		Resolver: glProtectedResolver(t.protectFn),
		Control: func(_, _ string, c syscall.RawConn) error {
			if t.protectFn == nil {
				return nil
			}
			_ = c.Control(func(fd uintptr) {
				t.protectFn(int32(fd))
			})
			return nil
		},
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", dialTarget, &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: host,
	})
	if err != nil {
		t.mu.Lock()
		t.tcpConnecting = false
		t.status.LastError = "TCP TLS 中继连接失败"
		t.mu.Unlock()
		return
	}
	if raw, ok := conn.NetConn().(*net.TCPConn); ok {
		_ = raw.SetNoDelay(true)
		_ = raw.SetKeepAlive(true)
		_ = raw.SetKeepAlivePeriod(25 * time.Second)
		_ = raw.SetReadBuffer(2 * 1024 * 1024)
		_ = raw.SetWriteBuffer(2 * 1024 * 1024)
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(ticket)))
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(hdr[:]); err != nil {
		_ = conn.Close()
		t.mu.Lock()
		t.tcpConnecting = false
		t.mu.Unlock()
		return
	}
	if _, err := conn.Write(ticket); err != nil {
		_ = conn.Close()
		t.mu.Lock()
		t.tcpConnecting = false
		t.mu.Unlock()
		return
	}
	_ = conn.SetWriteDeadline(time.Time{})

	t.mu.Lock()
	t.tcpConnecting = false
	t.tcpConn = conn
	t.missedUDPPongs = 0
	t.status.TransportMode = "relay_tcp"
	t.status.PeerAddr = tcpServer
	t.status.LastActivityUnix = time.Now().Unix()
	t.status.LastError = ""
	t.mu.Unlock()
	if t.logFn != nil {
		t.logFn("[GoLan-P2P] %s switched to TCP-TLS 1.3 BBR relay (%s, reason=%s)", t.spec.Tag, tcpServer, reason)
	}
	if t.onChange != nil {
		t.onChange()
	}
	if t.policy != "relay_only" {
		go t.sendDiscoOverRelay(true)
	}

	defer func() {
		_ = conn.Close()
		t.mu.Lock()
		if t.tcpConn == conn {
			t.tcpConn = nil
			if t.status.TransportMode == "relay_tcp" {
				t.status.TransportMode = "connecting"
			}
		}
		t.mu.Unlock()
	}()

	var rHdr [2]byte
	buf := make([]byte, glMaxPacket)
	for {
		_ = conn.SetReadDeadline(time.Now().Add(90 * time.Second))
		if _, err := io.ReadFull(conn, rHdr[:]); err != nil {
			return
		}
		n := int(binary.BigEndian.Uint16(rHdr[:]))
		if n < 12 || n > len(buf) {
			return
		}
		if _, err := io.ReadFull(conn, buf[:n]); err != nil {
			return
		}
		if buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 && buf[3] == glPktRelayData && bytes.Equal(buf[4:12], t.sid[:]) {
			inner := buf[12:n]
			if msg, ok := glParseDiscoPayload(inner); ok {
				t.handleDiscoMsg(msg)
				continue
			}
			t.mu.RLock()
			dst := t.wgClientAddr
			t.mu.RUnlock()
			if dst != nil {
				_, _ = t.localWG.WriteToUDP(inner, dst)
			}
		}
	}
}
