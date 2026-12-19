package main

import (
	"bufio"
	"bytes"
	"io"
	"net"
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
