package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

	glMaxPacket = 2048
)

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

	mu            sync.RWMutex
	localPort     uint16
	wgClientAddr  *net.UDPAddr
	relayUDPAddr  *net.UDPAddr
	gwDirectAddr  *net.UDPAddr
	gwStunAddr    *net.UDPAddr
	gwV6Addrs     []*net.UDPAddr
	directV4      *net.UDPAddr
	directV6      *net.UDPAddr
	lastDirectV4  time.Time
	lastDirectV6  time.Time
	udpRelayBound bool
	relayTicket   []byte
	stunTicket    []byte
	ticketExpires int64
	tcpConn       net.Conn
	tcpMu         sync.Mutex
	tcpConnecting bool
	status        MobileP2PStatus
}

var (
	glMu      sync.Mutex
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
	return u, nil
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
	if spec.RelayUDPServer != "" {
		relayUDP, _ = net.ResolveUDPAddr("udp4", spec.RelayUDPServer)
	}
	if relayUDP == nil && spec.RelayIP != "" {
		portStr := "34780"
		if _, p, err := net.SplitHostPort(spec.RelayUDPServer); err == nil && p != "" {
			portStr = p
		}
		relayUDP, _ = net.ResolveUDPAddr("udp4", net.JoinHostPort(spec.RelayIP, portStr))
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

	go t.localReadLoop()
	go t.extReadLoop(t.extV4, false)
	if t.extV6 != nil {
		go t.extReadLoop(t.extV6, true)
	}
	go t.controlLoop()
	return t, nil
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
		t.tcpConn = nil
		t.mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
	})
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
		v6Fresh := t.directV6 != nil && now.Sub(t.lastDirectV6) < 30*time.Second
		v4Fresh := t.directV4 != nil && now.Sub(t.lastDirectV4) < 30*time.Second
		v6Addr := t.directV6
		v4Addr := t.directV4
		pubAddr := t.gwDirectAddr
		relayUDP := t.relayUDPAddr
		tcpConn := t.tcpConn
		t.mu.Unlock()

		if t.policy != "relay_only" && v6Fresh && t.extV6 != nil {
			_, _ = t.extV6.WriteToUDP(buf[:n], v6Addr)
			continue
		}
		if t.policy != "relay_only" && v4Fresh {
			_, _ = t.extV4.WriteToUDP(buf[:n], v4Addr)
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
		if n >= 4 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 {
			switch buf[3] {
			case glPktStunResp:
				if n >= 15 {
					ipLen := int(buf[12])
					if (ipLen == 4 || ipLen == 16) && n >= 13+ipLen+2 {
						ip := net.IP(buf[13 : 13+ipLen])
						port := binary.BigEndian.Uint16(buf[13+ipLen : 15+ipLen])
						obs := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port))
						t.mu.Lock()
						t.status.ObservedStun = obs
						t.mu.Unlock()
					}
				}
			case glPktRelayBound:
				if n >= 13 && bytes.Equal(buf[5:13], t.sid[:]) {
					changed := false
					t.mu.Lock()
					t.udpRelayBound = true
					t.status.LastActivityUnix = time.Now().Unix()
					if t.status.TransportMode == "connecting" || t.status.TransportMode == "idle" {
						t.status.TransportMode = "relay_udp"
						if t.relayUDPAddr != nil {
							t.status.PeerAddr = t.relayUDPAddr.String()
						}
						changed = true
					}
					t.mu.Unlock()
					if changed && t.onChange != nil {
						t.onChange()
					}
				}
			case glPktP2PPunch:
				if n >= 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					var ack [12]byte
					ack[0], ack[1], ack[2], ack[3] = 'P', 'L', 0x01, glPktP2PPunchOK
					copy(ack[4:12], t.sid[:])
					_, _ = sock.WriteToUDP(ack[:], src)
					t.recordDirectHit(src, isV6)
				}
			case glPktP2PPunchOK:
				if n >= 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					t.recordDirectHit(src, isV6)
				}
			case glPktRelayData:
				if n > 12 && bytes.Equal(buf[4:12], t.sid[:]) {
					changed := false
					t.mu.Lock()
					dst := t.wgClientAddr
					t.status.LastActivityUnix = time.Now().Unix()
					directAlive := time.Since(t.lastDirectV6) < 30*time.Second || time.Since(t.lastDirectV4) < 30*time.Second
					if !directAlive && t.status.TransportMode != "relay_udp" {
						t.status.TransportMode = "relay_udp"
						t.status.PeerAddr = src.String()
						changed = true
					}
					t.mu.Unlock()
					if dst != nil {
						_, _ = t.localWG.WriteToUDP(buf[12:n], dst)
					}
					if changed && t.onChange != nil {
						t.onChange()
					}
				}
			case glPktRelayPong:
				t.mu.Lock()
				t.status.LastActivityUnix = time.Now().Unix()
				t.mu.Unlock()
			}
			continue
		}
		// Raw WireGuard packet via direct/P2P
		if n >= 16 {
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

func (t *mobileP2PTunnel) recordDirectHit(src *net.UDPAddr, isV6 bool) {
	t.mu.Lock()
	now := time.Now()
	t.status.LastActivityUnix = now.Unix()
	mode := "p2p_udp"
	if t.gwDirectAddr != nil && t.gwDirectAddr.Port == src.Port && t.gwDirectAddr.IP.Equal(src.IP) {
		mode = "direct_public"
	} else if isV6 {
		mode = "p2p_ipv6"
	}
	if isV6 {
		t.directV6 = src
		t.lastDirectV6 = now
	} else {
		t.directV4 = src
		t.lastDirectV4 = now
	}
	changed := t.status.TransportMode != mode
	t.status.TransportMode = mode
	t.status.PeerAddr = src.String()
	t.mu.Unlock()
	if changed {
		if t.logFn != nil {
			t.logFn("[GoLan-P2P] %s switched to %s (%s)", t.spec.Tag, mode, src.String())
		}
		if t.onChange != nil {
			t.onChange()
		}
	}
}

func (t *mobileP2PTunnel) controlLoop() {
	var punch [12]byte
	punch[0], punch[1], punch[2], punch[3] = 'P', 'L', 0x01, glPktP2PPunch
	copy(punch[4:12], t.sid[:])

	var ping [12]byte
	ping[0], ping[1], ping[2], ping[3] = 'P', 'L', 0x01, glPktRelayPing
	copy(ping[4:12], t.sid[:])

	if t.policy != "relay_only" {
		t.sendStunAndPunches(punch[:])
		select {
		case <-t.stopCh:
			return
		case <-time.After(450 * time.Millisecond):
		}
		t.exchangeSignal()
		for i := 0; i < 3; i++ {
			t.sendPunchesOnly(punch[:])
			select {
			case <-t.stopCh:
				return
			case <-time.After(120 * time.Millisecond):
			}
		}
	}

	if t.policy != "p2p_only" {
		t.sendUDPRelayBind()
		go func() {
			select {
			case <-t.stopCh:
				return
			case <-time.After(3 * time.Second):
				t.maybeStartTCPFallback()
			}
		}()
	}

	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-t.stopCh:
			return
		case <-ticker.C:
			t.mu.RLock()
			directAlive := time.Since(t.lastDirectV6) < 30*time.Second || time.Since(t.lastDirectV4) < 30*time.Second
			needRenew := time.Now().Unix()+180 >= t.ticketExpires
			hasTCP := t.tcpConn != nil
			relayUDP := t.relayUDPAddr
			udpBound := t.udpRelayBound
			v6 := t.directV6
			v4 := t.directV4
			t.mu.RUnlock()

			if directAlive && t.policy != "relay_only" {
				if v6 != nil && t.extV6 != nil {
					_, _ = t.extV6.WriteToUDP(punch[:], v6)
				}
				if v4 != nil {
					_, _ = t.extV4.WriteToUDP(punch[:], v4)
				}
			}
			if needRenew || (!directAlive && t.policy != "relay_only") {
				if t.policy != "relay_only" {
					t.sendStunAndPunches(punch[:])
				}
				t.exchangeSignal()
				if t.policy != "relay_only" {
					t.sendPunchesOnly(punch[:])
				}
			}
			if !directAlive && t.policy != "p2p_only" {
				if hasTCP {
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
				} else {
					t.sendUDPRelayBind()
					if relayUDP != nil {
						_, _ = t.extV4.WriteToUDP(ping[:], relayUDP)
					}
					if !udpBound {
						go t.maybeStartTCPFallback()
					}
				}
			}
		}
	}
}

func (t *mobileP2PTunnel) sendStunAndPunches(punch []byte) {
	t.mu.RLock()
	relayUDP := t.relayUDPAddr
	stunPkt := t.stunTicket
	t.mu.RUnlock()
	if relayUDP != nil && len(stunPkt) == 44 {
		_, _ = t.extV4.WriteToUDP(stunPkt, relayUDP)
	}
	t.sendPunchesOnly(punch)
}

func (t *mobileP2PTunnel) sendPunchesOnly(punch []byte) {
	t.mu.RLock()
	pubAddr := t.gwDirectAddr
	v6List := append([]*net.UDPAddr(nil), t.gwV6Addrs...)
	stunAddr := t.gwStunAddr
	t.mu.RUnlock()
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
		_, _ = t.extV4.WriteToUDP(punch, stunAddr)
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
				out = append(out, net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)))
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
		Timeout: 5 * time.Second,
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

func (t *mobileP2PTunnel) maybeStartTCPFallback() {
	t.mu.Lock()
	directAlive := time.Since(t.lastDirectV6) < 30*time.Second || time.Since(t.lastDirectV4) < 30*time.Second
	if directAlive || t.udpRelayBound || t.tcpConn != nil || t.tcpConnecting || len(t.relayTicket) != 37 || t.spec.RelayTCPServer == "" {
		t.mu.Unlock()
		return
	}
	t.tcpConnecting = true
	ticket := append([]byte(nil), t.relayTicket...)
	tcpServer := t.spec.RelayTCPServer
	t.mu.Unlock()

	host, _, _ := net.SplitHostPort(tcpServer)
	dialer := &net.Dialer{
		Timeout: 6 * time.Second,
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
	conn, err := tls.DialWithDialer(dialer, "tcp", tcpServer, &tls.Config{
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

	t.mu.Lock()
	t.tcpConnecting = false
	t.tcpConn = conn
	t.status.TransportMode = "relay_tcp"
	t.status.PeerAddr = tcpServer
	t.status.LastActivityUnix = time.Now().Unix()
	t.status.LastError = ""
	t.mu.Unlock()
	if t.logFn != nil {
		t.logFn("[GoLan-P2P] %s UDP blocked, switched to TCP-TLS relay (%s)", t.spec.Tag, tcpServer)
	}
	if t.onChange != nil {
		t.onChange()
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
			t.mu.RLock()
			dst := t.wgClientAddr
			t.mu.RUnlock()
			if dst != nil {
				_, _ = t.localWG.WriteToUDP(buf[12:n], dst)
			}
		}
	}
}
