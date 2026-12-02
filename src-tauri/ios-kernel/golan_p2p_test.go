package main

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestRewriteGoLanP2PPortsAndLifecycle(t *testing.T) {
	// 1. Mock UDP Agent for P2P punch verification
	agentConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer agentConn.Close()
	agentAddr := agentConn.LocalAddr().(*net.UDPAddr)

	sid := [8]byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	done := make(chan bool, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = agentConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, src, err := agentConn.ReadFromUDP(buf)
			if err != nil {
				done <- false
				return
			}
			if n >= 12 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 && buf[3] == glPktP2PPunch {
				ack := make([]byte, 12)
				ack[0], ack[1], ack[2], ack[3] = 'P', 'L', 0x01, glPktP2PPunchOK
				copy(ack[4:12], sid[:])
				_, _ = agentConn.WriteToUDP(ack, src)
			} else if n >= 16 {
				reply := append([]byte("MOBILE-P2P:"), buf[:n]...)
				_, _ = agentConn.WriteToUDP(reply, src)
				done <- true
				return
			}
		}
	}()

	wd := t.TempDir()
	specs := []MobileP2PTunnelSpec{
		{
			Tag:             "go-lan-office",
			ProfileID:       "office",
			ProfileName:     "Office",
			SessionID:       "1020304050607080",
			GatewayStunAddr: agentAddr.String(),
			TransportPolicy: "p2p_only",
			PlaceholderPort: 51890,
			TicketExpiresAt: time.Now().Unix() + 900,
		},
	}
	rawSpecs, _ := json.Marshal(specs)
	if err := os.WriteFile(filepath.Join(wd, "golan_p2p.json"), rawSpecs, 0o600); err != nil {
		t.Fatal(err)
	}

	inCfg := `{"outbounds":[{"type":"wireguard","tag":"go-lan-office","server":"127.0.0.1","server_port":51890}]}`
	var protectCalled bool
	outCfg := StartGoLanP2PFromWorkDir(inCfg, wd, func(_ int32) {
		protectCalled = true
	}, nil)
	defer StopGoLanP2P()

	if !protectCalled {
		t.Fatalf("expected protect callback to be invoked on external sockets")
	}

	var parsed struct {
		Outbounds []struct {
			Tag        string `json:"tag"`
			Server     string `json:"server"`
			ServerPort int    `json:"server_port"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal([]byte(outCfg), &parsed); err != nil {
		t.Fatal(err)
	}
	if len(parsed.Outbounds) != 1 || parsed.Outbounds[0].Server != "127.0.0.1" || parsed.Outbounds[0].ServerPort == 51890 || parsed.Outbounds[0].ServerPort <= 0 {
		t.Fatalf("unexpected rewritten config: %s", outCfg)
	}
	boundPort := parsed.Outbounds[0].ServerPort

	time.Sleep(250 * time.Millisecond)

	// Verify status sidecar persisted p2p_udp
	statusRaw, err := os.ReadFile(filepath.Join(wd, "golan_p2p_status.json"))
	if err != nil {
		t.Fatalf("missing golan_p2p_status.json: %v", err)
	}
	var stMap map[string]MobileP2PStatus
	if err := json.Unmarshal(statusRaw, &stMap); err != nil {
		t.Fatal(err)
	}
	if stMap["office"].TransportMode != "p2p_udp" {
		t.Fatalf("expected p2p_udp, got %+v", stMap["office"])
	}

	// Send simulated WG packet through local loopback port
	simWG, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer simWG.Close()
	payload := []byte("0123456789abcdef-mobile-wg-pkt")
	_, err = simWG.WriteToUDP(payload, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: boundPort})
	if err != nil {
		t.Fatal(err)
	}
	_ = simWG.SetReadDeadline(time.Now().Add(2 * time.Second))
	rx := make([]byte, 256)
	n, _, err := simWG.ReadFromUDP(rx)
	if err != nil {
		t.Fatalf("failed to receive P2P reply: %v", err)
	}
	want := "MOBILE-P2P:" + string(payload)
	if string(rx[:n]) != want {
		t.Fatalf("got %q want %q", string(rx[:n]), want)
	}
	if !<-done {
		t.Fatalf("agent goroutine did not observe WG packet")
	}
}

func TestMobileRelayUDPFallback(t *testing.T) {
	hubConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer hubConn.Close()
	hubAddr := hubConn.LocalAddr().(*net.UDPAddr)

	sid := [8]byte{0xaa, 0xbb, 0xcc, 0xdd, 0x11, 0x22, 0x33, 0x44}
	ticket := make([]byte, 37)
	ticket[0], ticket[1], ticket[2], ticket[3], ticket[4] = 'P', 'L', 0x01, glPktRelayBind, 0x01
	copy(ticket[5:13], sid[:])
	binary.BigEndian.PutUint64(ticket[13:21], uint64(time.Now().Unix()+900))
	ticketB64 := base64.RawURLEncoding.EncodeToString(ticket)

	go func() {
		buf := make([]byte, 2048)
		for {
			_ = hubConn.SetReadDeadline(time.Now().Add(3 * time.Second))
			n, src, err := hubConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == 37 && buf[3] == glPktRelayBind {
				ack := make([]byte, 13)
				ack[0], ack[1], ack[2], ack[3], ack[4] = 'P', 'L', 0x01, glPktRelayBound, 0x01
				copy(ack[5:13], sid[:])
				_, _ = hubConn.WriteToUDP(ack, src)
			} else if n > 12 && buf[3] == glPktRelayData {
				out := make([]byte, 12+len("HUB:")+(n-12))
				out[0], out[1], out[2], out[3] = 'P', 'L', 0x01, glPktRelayData
				copy(out[4:12], sid[:])
				copy(out[12:], "HUB:")
				copy(out[16:], buf[12:n])
				_, _ = hubConn.WriteToUDP(out, src)
				return
			}
		}
	}()

	wd := t.TempDir()
	specs := []MobileP2PTunnelSpec{
		{
			Tag:             "go-lan-nas",
			ProfileID:       "nas",
			SessionID:       "aabbccdd11223344",
			RelayUDPServer:  hubAddr.String(),
			RelayBindTicket: ticketB64,
			TransportPolicy: "relay_only",
			PlaceholderPort: 51891,
			TicketExpiresAt: time.Now().Unix() + 900,
		},
	}
	rawSpecs, _ := json.Marshal(specs)
	_ = os.WriteFile(filepath.Join(wd, "golan_p2p.json"), rawSpecs, 0o600)

	inCfg := `{"outbounds":[{"type":"wireguard","tag":"go-lan-nas","server":"127.0.0.1","server_port":51891}]}`
	outCfg := StartGoLanP2PFromWorkDir(inCfg, wd, nil, nil)
	defer StopGoLanP2P()

	var parsed struct {
		Outbounds []struct {
			ServerPort int `json:"server_port"`
		} `json:"outbounds"`
	}
	_ = json.Unmarshal([]byte(outCfg), &parsed)
	time.Sleep(200 * time.Millisecond)

	simWG, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer simWG.Close()
	_, _ = simWG.WriteToUDP([]byte("wg-relay-ciphertext"), &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: parsed.Outbounds[0].ServerPort})
	_ = simWG.SetReadDeadline(time.Now().Add(2 * time.Second))
	rx := make([]byte, 256)
	n, _, err := simWG.ReadFromUDP(rx)
	if err != nil {
		t.Fatalf("failed to receive relay reply: %v", err)
	}
	if string(rx[:n]) != "HUB:wg-relay-ciphertext" {
		t.Fatalf("got %q", string(rx[:n]))
	}
}

func TestMobileRelayBootstrapAutomaticP2PUpgrade(t *testing.T) {
	// Starts strictly on VPS UDP Relay (no GatewayStunAddr or GatewayDirect configured!);
	// verifies mobile sends in-band Disco (PL\x01\x12) over the relay, receives peer's
	// candidate, completes bidirectional hole punching, and automatically upgrades to p2p_udp.
	hubConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer hubConn.Close()

	agentConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer agentConn.Close()
	agentAddr := agentConn.LocalAddr().(*net.UDPAddr)

	sid := [8]byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}
	ticket := make([]byte, 37)
	ticket[0], ticket[1], ticket[2], ticket[3], ticket[4] = 'P', 'L', 0x01, glPktRelayBind, 0x01
	copy(ticket[5:13], sid[:])
	binary.BigEndian.PutUint64(ticket[13:21], uint64(time.Now().Unix()+900))
	ticketB64 := base64.RawURLEncoding.EncodeToString(ticket)

	// Mock hub: binds relay, reflects STUN, and relays Disco from mobile -> agent & back
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = hubConn.SetReadDeadline(time.Now().Add(4 * time.Second))
			n, src, err := hubConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == 37 && buf[3] == glPktRelayBind {
				ack := make([]byte, 13)
				ack[0], ack[1], ack[2], ack[3], ack[4] = 'P', 'L', 0x01, glPktRelayBound, 0x01
				copy(ack[5:13], sid[:])
				_, _ = hubConn.WriteToUDP(ack, src)
			} else if n > 12 && buf[3] == glPktRelayData {
				if msg, ok := glParseDiscoPayload(buf[12:n]); ok && msg.Reply {
					replyInner := glBuildDiscoPayload(glDiscoMsg{
						Stun:  agentAddr.String(),
						Reply: false,
					})
					out := make([]byte, 12+len(replyInner))
					out[0], out[1], out[2], out[3] = 'P', 'L', 0x01, glPktRelayData
					copy(out[4:12], sid[:])
					copy(out[12:], replyInner)
					_, _ = hubConn.WriteToUDP(out, src)
				}
			}
		}
	}()

	// Mock agent direct UDP socket: answers P2P Punch with PunchOK and echoes WG packet directly!
	gotDirectWG := make(chan bool, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = agentConn.SetReadDeadline(time.Now().Add(4 * time.Second))
			n, src, err := agentConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n >= 12 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 && buf[3] == glPktP2PPunch {
				ack := make([]byte, 12)
				ack[0], ack[1], ack[2], ack[3] = 'P', 'L', 0x01, glPktP2PPunchOK
				copy(ack[4:12], sid[:])
				_, _ = agentConn.WriteToUDP(ack, src)
			} else if n >= 32 {
				_, _ = agentConn.WriteToUDP(buf[:n], src)
				select {
				case gotDirectWG <- true:
				default:
				}
				return
			}
		}
	}()

	wd := t.TempDir()
	specs := []MobileP2PTunnelSpec{
		{
			Tag:             "go-lan-auto",
			ProfileID:       "auto1",
			SessionID:       "deadbeef01020304",
			RelayUDPServer:  hubConn.LocalAddr().String(),
			RelayBindTicket: ticketB64,
			TransportPolicy: "auto",
			PlaceholderPort: 51892,
			TicketExpiresAt: time.Now().Unix() + 900,
		},
	}
	rawSpecs, _ := json.Marshal(specs)
	_ = os.WriteFile(filepath.Join(wd, "golan_p2p.json"), rawSpecs, 0o600)

	inCfg := `{"outbounds":[{"type":"wireguard","tag":"go-lan-auto","server":"127.0.0.1","server_port":51892}]}`
	outCfg := StartGoLanP2PFromWorkDir(inCfg, wd, nil, nil)
	defer StopGoLanP2P()

	var parsed struct {
		Outbounds []struct {
			ServerPort int `json:"server_port"`
		} `json:"outbounds"`
	}
	_ = json.Unmarshal([]byte(outCfg), &parsed)

	// Wait for Relay -> Disco -> P2P automatic upgrade
	deadline := time.Now().Add(3 * time.Second)
	upgraded := false
	for time.Now().Before(deadline) {
		raw, err := os.ReadFile(filepath.Join(wd, "golan_p2p_status.json"))
		if err == nil {
			var stMap map[string]MobileP2PStatus
			if json.Unmarshal(raw, &stMap) == nil && stMap["auto1"].TransportMode == "p2p_udp" {
				upgraded = true
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !upgraded {
		raw, _ := os.ReadFile(filepath.Join(wd, "golan_p2p_status.json"))
		t.Fatalf("expected automatic Relay -> p2p_udp upgrade, status=%s", string(raw))
	}

	// Send valid-header WireGuard packet via local loopback and verify it arrives DIRECT at agentConn!
	simWG, _ := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	defer simWG.Close()
	wgPkt := make([]byte, 48)
	wgPkt[0] = 0x04 // WireGuard transport data
	copy(wgPkt[16:], "DIRECT_AFTER_UPGRADE")
	_, _ = simWG.WriteToUDP(wgPkt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: parsed.Outbounds[0].ServerPort})

	select {
	case <-gotDirectWG:
		// success!
	case <-time.After(2 * time.Second):
		t.Fatal("WG packet did not traverse upgraded direct P2P path")
	}
}

func TestMobileDualPortSTUNAndBirthdayP2P(t *testing.T) {
	if got := glClassifyNAT("106.80.7.97:36183", "106.80.7.97:36183"); got != glNatCone {
		t.Fatalf("expected cone, got %q", got)
	}
	if got := glClassifyNAT("106.80.7.97:36183", "106.80.7.97:36186"); got != glNatSymmetricSeq {
		t.Fatalf("expected symmetric_seq, got %q", got)
	}
	if got := glClassifyNAT("106.80.7.97:36183", "106.80.7.97:58999"); got != glNatSymmetric {
		t.Fatalf("expected symmetric, got %q", got)
	}

	// Dual-port STUN reflection + Birthday Paradox (Mobile Symmetric -> Gateway Cone)
	stun1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer stun1.Close()
	stun2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer stun2.Close()

	serveStun := func(c *net.UDPConn, repPort uint16) {
		go func() {
			buf := make([]byte, 128)
			for {
				_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
				n, src, err := c.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if n == 44 && buf[3] == glPktStunReq {
					resp := make([]byte, 19)
					resp[0], resp[1], resp[2], resp[3] = 'P', 'L', 0x01, glPktStunResp
					copy(resp[4:12], buf[20:28])
					resp[12] = 4
					copy(resp[13:17], net.IPv4(198, 51, 100, 7).To4())
					resp[17] = byte(repPort >> 8)
					resp[18] = byte(repPort)
					_, _ = c.WriteToUDP(resp, src)
				}
			}
		}()
	}
	serveStun(stun1, 36000)
	serveStun(stun2, 54321) // Hard Symmetric NAT

	stunTicket := make([]byte, 44)
	stunTicket[0], stunTicket[1], stunTicket[2], stunTicket[3] = 'P', 'L', 0x01, glPktStunReq
	var protectedCount atomic.Int32
	tun, err := startMobileP2PTunnel(MobileP2PTunnelSpec{
		Tag:             "go-lan-bday",
		ProfileID:       "bday1",
		SessionID:       "0a0b0c0d1a1b1c1d",
		RelayUDPServer:  stun1.LocalAddr().String(),
		StunTicket:      base64.RawURLEncoding.EncodeToString(stunTicket),
		TransportPolicy: "auto",
		TicketExpiresAt: time.Now().Unix() + 900,
	}, func(_ int32) {
		protectedCount.Add(1)
	}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tun.close()

	tun.mu.Lock()
	tun.stun2UDPAddr = stun2.LocalAddr().(*net.UDPAddr)
	tun.mu.Unlock()
	tun.startLoops()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		tun.mu.RLock()
		nat := tun.natType
		tun.mu.RUnlock()
		if nat == glNatSymmetric {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	tun.mu.RLock()
	gotNat := tun.natType
	tun.mu.RUnlock()
	if gotNat != glNatSymmetric {
		t.Fatalf("expected mobile NAT classification %q, got %q", glNatSymmetric, gotNat)
	}

	// Mock Cone gateway that ignores mobile's extV4 port and replies to one Birthday probe socket!
	coneGW, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer coneGW.Close()
	extV4Port := tun.extV4.LocalAddr().(*net.UDPAddr).Port
	gotBdayWG := make(chan bool, 1)

	go func() {
		buf := make([]byte, 2048)
		var winPort int
		for {
			_ = coneGW.SetReadDeadline(time.Now().Add(4 * time.Second))
			n, src, err := coneGW.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if src.Port == extV4Port {
				continue // simulate Symmetric NAT blocking primary socket
			}
			if n >= 12 && buf[0] == 'P' && buf[1] == 'L' && buf[2] == 0x01 && buf[3] == glPktP2PPunch {
				if winPort == 0 {
					winPort = src.Port
					ack := make([]byte, 12)
					ack[0], ack[1], ack[2], ack[3] = 'P', 'L', 0x01, glPktP2PPunchOK
					copy(ack[4:12], tun.sid[:])
					_, _ = coneGW.WriteToUDP(ack, src)
				}
			} else if glIsLikelyWireGuard(buf[:n]) && src.Port == winPort {
				_, _ = coneGW.WriteToUDP(buf[:n], src)
				gotBdayWG <- true
				return
			}
		}
	}()

	tun.handleDiscoMsg(&glDiscoMsg{
		Stun:  coneGW.LocalAddr().String(),
		Stun2: coneGW.LocalAddr().String(),
		Nat:   glNatCone,
		Reply: false,
	})

	deadline = time.Now().Add(3 * time.Second)
	promoted := false
	for time.Now().Before(deadline) {
		tun.mu.RLock()
		promoted = tun.directViaBday && tun.birthdayV4 != nil && tun.status.TransportMode == "p2p_udp"
		tun.mu.RUnlock()
		if promoted {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if !promoted {
		t.Fatal("expected mobile tunnel to promote birthdayV4 and switch to p2p_udp")
	}

	// Send WG packet via localWG and verify roundtrip via winning Birthday socket!
	simWG, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer simWG.Close()
	wgPkt := make([]byte, 48)
	wgPkt[0] = 0x04
	copy(wgPkt[16:], "MOBILE_BDAY_WG!!")
	_, _ = simWG.WriteToUDP(wgPkt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(tun.localPort)})

	select {
	case <-gotBdayWG:
	case <-time.After(2 * time.Second):
		t.Fatal("WG packet did not traverse mobile Birthday winning socket")
	}
	_ = simWG.SetReadDeadline(time.Now().Add(2 * time.Second))
	rx := make([]byte, 128)
	n, _, err := simWG.ReadFromUDP(rx)
	if err != nil || string(rx[16:32]) != "MOBILE_BDAY_WG!!" || n != 48 {
		t.Fatalf("unexpected birthday WG echo: n=%d err=%v", n, err)
	}
	if got := protectedCount.Load(); got < 10 {
		t.Fatalf("expected protectFn invoked on mobile birthday probe sockets, got %d", got)
	}
}
