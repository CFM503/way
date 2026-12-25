package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestBulkFrameBoundaries(t *testing.T) {
	for _, masked := range []bool{false, true} {
		for _, mode := range []int{cipherModeXOR, cipherModeAEAD} {
			c := NewCryptoMode("test", mode)
			var wire bytes.Buffer
			// A Ping and several short frames can share the next large read.
			sizes := []int{90000, 90000, 81000, 1, 125, 126, 65535, 65536, 120000, 300000, 7}
			for i, size := range sizes {
				if i == 3 {
					if err := writeWSFrame(&wire, []byte("ping"), 9, masked); err != nil {
						t.Fatal(err)
					}
				}
				data := bytes.Repeat([]byte{byte(i + 1)}, size)
				if err := writeWSFrame(&wire, c.sealFrame(data), 2, masked); err != nil {
					t.Fatal(err)
				}
			}
			r := wsBulkReader{br: bufio.NewReader(&wire)}
			buf := make([]byte, 128*1024)
			for i, size := range sizes {
				data, err := r.next(io.Discard, buf, c)
				if err != nil || !bytes.Equal(data, bytes.Repeat([]byte{byte(i + 1)}, size)) {
					t.Fatalf("masked=%t mode=%d frame=%d got=%d want=%d err=%v", masked, mode, i, len(data), size, err)
				}
				clear(buf)
			}
		}
	}
}

func TestMuxSmallWindow(t *testing.T) {
	g := newCreditGate()
	g.Enable(64 << 10)
	// A short write leaves the receiver below the 32 KiB refund threshold.
	if !g.Acquire(11, time.Second) || g.chunkSize() != 32<<10 || !g.Acquire(g.chunkSize(), time.Second) {
		t.Fatal("a short prefix blocked the next chunk")
	}
	if g.Acquire(g.chunkSize(), time.Millisecond) {
		t.Fatal("the sender exceeded the advertised credit")
	}
	g.Release(11)
	if !g.Acquire(g.chunkSize(), time.Second) {
		t.Fatal("the sender ignored refunded credit")
	}
	g.UpgradeWindow(4 << 20)
	if g.chunkSize() != maxMuxV2Chunk {
		t.Fatal("large window did not restore jumbo frames")
	}
}

func TestHTTPProxyFirstHostAndConnectTail(t *testing.T) {
	pool := &sync.Pool{New: func() any { b := make([]byte, MaxHeaderSize); return &b }}
	request := []byte("GET / HTTP/1.1\r\nHost: example.org:8080\r\n\r\n")
	host, port, response, initial := readHTTPProxy(bytes.NewReader(request[3:]), request[:3], pool)
	if host != "example.org" || port != "8080" || response != nil || !bytes.Equal(request, initial) {
		t.Fatal("origin-form request lost its first Host header or request bytes")
	}
	request = []byte("CONNECT [::1]:443 HTTP/1.1\r\n\r\ntail")
	host, port, response, initial = readHTTPProxy(bytes.NewReader(nil), request, pool)
	if host != "::1" || port != "443" || !bytes.Equal(response, http200Resp) || string(initial) != "tail" {
		t.Fatal("CONNECT lost the first bytes of the tunnel")
	}
}

func TestMuxTargetHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	cfg := &Config{ConnTimeout: 5, BufPool: &sync.Pool{New: func() any {
		b := make([]byte, 128*1024)
		return &b
	}}}
	a, b := net.Pipe()
	var endpoints [2]*net.TCPConn
	var wg sync.WaitGroup
	for i, ws := range []net.Conn{a, b} {
		conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		endpoints[i] = conn.(*net.TCPConn)
		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		peer, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		session := newMuxSession(ws, bufio.NewReader(ws), nil, cfg, time.Second, i == 1)
		defer session.Close()
		st := newMuxStream(1, session)
		session.streams[1] = st
		st.setTargetConn(peer)
		wg.Go(session.readLoop)
		wg.Go(func() { defer st.Close(); st.relayTCP(peer) })
	}
	for _, i := range []int{1, 0} {
		want := bytes.Repeat([]byte{byte(i + 1)}, 256*1024+11)
		if _, err := endpoints[i].Write(want); err != nil {
			t.Fatal(err)
		}
		if err := endpoints[i].CloseWrite(); err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(endpoints[1-i])
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("direction %d got %d bytes, err=%v", i, len(got), err)
		}
	}
	a.Close()
	b.Close()
	wg.Wait()
}

func TestEndToEndForwardingAndSecurity(t *testing.T) {
	// Echo TCP target (supports half-close) and echo UDP target.
	tcpTarget, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpTarget.Close()
	go func() {
		for {
			c, err := tcpTarget.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
				if tc, ok := conn.(*net.TCPConn); ok {
					_ = tc.CloseWrite()
				}
			}(c)
		}
	}()

	udpTarget, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer udpTarget.Close()
	go func() {
		var buf [2048]byte
		for {
			n, addr, err := udpTarget.ReadFromUDP(buf[:])
			if err != nil {
				return
			}
			_, _ = udpTarget.WriteToUDP(buf[:n], addr)
		}
	}()

	tHost, tPortStr, _ := net.SplitHostPort(tcpTarget.Addr().String())
	tPort, _ := strconv.Atoi(tPortStr)
	uPort := udpTarget.LocalAddr().(*net.UDPAddr).Port

	// Security boundary checks: BlockLocal & ServerBlockLocal must reject loopback by default.
	if !isLocalTarget("127.0.0.1") || !isLocalTarget("localhost") || !isLocalTarget("[::1]") {
		t.Fatal("isLocalTarget failed to detect loopback")
	}
	if !serverTargetBlocked(&Config{ServerBlockLocal: true}, "127.0.0.1:80") {
		t.Fatal("ServerBlockLocal failed to block loopback target")
	}
	if !clientUDPDatagramBlocked(&Config{BlockLocal: true}, []byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53, 'x'}) {
		t.Fatal("clientUDPDatagramBlocked failed to block loopback UDP")
	}

	makePools := func(aead bool) (*sync.Pool, *sync.Pool) {
		sz := maxMuxV2Chunk + 14 + MuxHeaderLen + aeadOverhead
		return &sync.Pool{New: func() any { b := make([]byte, sz); return &b }},
			&sync.Pool{New: func() any { b := make([]byte, MaxHeaderSize); return &b }}
	}

	for _, tc := range []struct {
		name string
		mux  bool
		quic bool
		aead bool
	}{
		{"ws-mux-xor", true, false, false},
		{"ws-mux-aead", true, false, true},
		{"ws-nomux-xor", false, false, false},
		{"quic-pinned", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mode := cipherModeXOR
			cipherName := ""
			if tc.aead {
				mode, cipherName = cipherModeAEAD, "aead"
			}
			srvLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer srvLn.Close()
			srvAddr := srvLn.Addr().String()

			srvBuf, srvHdr := makePools(tc.aead)
			srvCfg := &Config{
				Key: "test-key", Cipher: cipherName, ConnTimeout: 5, MaxConns: 128,
				Crypto: NewCryptoMode("test-key", mode), BufPool: srvBuf, HeaderBufPool: srvHdr,
			}
			shutdown := make(chan struct{})
			defer close(shutdown)
			if tc.quic {
				go startQUICServer(srvAddr, srvCfg, shutdown)
				time.Sleep(40 * time.Millisecond)
			}
			go func() {
				for {
					c, err := srvLn.Accept()
					if err != nil {
						return
					}
					go handleConnection(c, srvCfg)
				}
			}()

			scheme := "ws"
			if tc.quic {
				scheme = "quic"
			}
			upStr := scheme + "://" + srvAddr
			parsed, _ := url.Parse(upStr)
			_, sPort, _ := net.SplitHostPort(srvAddr)
			cliBuf, cliHdr := makePools(tc.aead)
			cliCfg := &Config{
				Upstream: upStr, ParsedUpstream: parsed, UpstreamHost: "127.0.0.1", UpstreamPort: sPort,
				IsQUICUpstream: tc.quic, VerifyQUIC: tc.quic,
				Key: "test-key", Cipher: cipherName, ConnTimeout: 5, MaxConns: 128,
				Mux: tc.mux, MuxSessions: 2, QUICConns: 1,
				Crypto: NewCryptoMode("test-key", mode), BufPool: cliBuf, HeaderBufPool: cliHdr,
			}
			if tc.quic {
				qp, err := NewQUICClientPool(cliCfg)
				if err != nil {
					t.Fatal(err)
				}
				cliCfg.QUICPool = qp
				defer qp.Close()
			} else if tc.mux {
				cliCfg.MuxPool = NewMuxClientPool(cliCfg, 2)
				defer cliCfg.MuxPool.Close()
			}

			cliLn, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer cliLn.Close()
			go func() {
				for {
					c, err := cliLn.Accept()
					if err != nil {
						return
					}
					go handleConnection(c, cliCfg)
				}
			}()

			// 1. TCP forwarding across <64KiB (16-bit WS) and >128KiB (64-bit Jumbo WS) + half-close.
			socksConn, err := net.DialTimeout("tcp4", cliLn.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer socksConn.Close()
			_ = socksConn.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = socksConn.Write([]byte{0x05, 0x01, 0x00})
			var greet [2]byte
			if _, err := io.ReadFull(socksConn, greet[:]); err != nil || greet[1] != 0 {
				t.Fatalf("greeting err=%v resp=%v", err, greet)
			}
			req := []byte{0x05, 0x01, 0x00, 0x01}
			req = append(req, net.ParseIP(tHost).To4()...)
			req = append(req, byte(tPort>>8), byte(tPort))
			_, _ = socksConn.Write(req)
			var rep [10]byte
			if _, err := io.ReadFull(socksConn, rep[:]); err != nil || rep[1] != 0 {
				t.Fatalf("connect err=%v rep=%v", err, rep)
			}
			payload := bytes.Repeat([]byte("GoWayBandwidthSaturation!"), 12000) // 300 KB
			errCh := make(chan error, 1)
			go func() {
				for off := 0; off < len(payload); {
					step := min(40000, len(payload)-off) // exercises <=64KiB 16-bit frames too
					n, wErr := socksConn.Write(payload[off : off+step])
					off += n
					if wErr != nil {
						errCh <- wErr
						return
					}
				}
				errCh <- socksConn.(*net.TCPConn).CloseWrite()
			}()
			got, err := io.ReadAll(socksConn)
			if wErr := <-errCh; wErr != nil {
				t.Fatalf("write err: %v", wErr)
			}
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("got=%d want=%d err=%v", len(got), len(payload), err)
			}

			// 2. SOCKS5 UDP ASSOCIATE end-to-end check.
			udpCtrl, err := net.DialTimeout("tcp4", cliLn.Addr().String(), 2*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer udpCtrl.Close()
			_ = udpCtrl.SetDeadline(time.Now().Add(5 * time.Second))
			_, _ = udpCtrl.Write([]byte{0x05, 0x01, 0x00})
			_, _ = io.ReadFull(udpCtrl, greet[:])
			_, _ = udpCtrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			if _, err := io.ReadFull(udpCtrl, rep[:]); err != nil || rep[1] != 0 {
				t.Fatalf("udp associate err=%v rep=%v", err, rep)
			}
			relayUDP := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
			uCli, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatal(err)
			}
			defer uCli.Close()
			_ = uCli.SetDeadline(time.Now().Add(3 * time.Second))
			pkt := []byte{0, 0, 0, 1, 127, 0, 0, 1, byte(uPort >> 8), byte(uPort)}
			pkt = append(pkt, []byte("udp-ping-payload")...)
			if _, err := uCli.WriteToUDP(pkt, relayUDP); err != nil {
				t.Fatal(err)
			}
			var uResp [128]byte
			rn, _, err := uCli.ReadFromUDP(uResp[:])
			if err != nil || string(uResp[10:rn]) != "udp-ping-payload" {
				t.Fatalf("udp echo mismatch: n=%d err=%v", rn, err)
			}
		})
	}
}
