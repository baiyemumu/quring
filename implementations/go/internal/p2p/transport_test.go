package p2p_test

import (
	"bytes"
	"net"
	"sync"
	"testing"
	"time"

	"qam-node-go/internal/p2p"
)

func TestTransportFrameRoundtrip(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	got := make(chan []byte, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		raw, err := p2p.RecvFrame(conn, 5*time.Second)
		if err != nil {
			t.Errorf("recv: %v", err)
			return
		}
		got <- raw
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	payload := []byte("QAMGSP-test-frame")
	if err := p2p.SendTo("127.0.0.1", port, payload, 5*time.Second); err != nil {
		t.Fatalf("send_to: %v", err)
	}
	select {
	case raw := <-got:
		if !bytes.Equal(raw, payload) {
			t.Fatalf("frame roundtrip mismatch: %q != %q", raw, payload)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for the frame")
	}
}

func TestTransportFrameTooLarge(t *testing.T) {
	oversize := make([]byte, p2p.MaxFrameBytes+1)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = p2p.RecvFrame(conn, time.Second)
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := p2p.SendTo("127.0.0.1", port, oversize, 5*time.Second); err == nil {
		t.Fatal("oversize frame must be rejected")
	}
}

func TestLoopbackServerDeliversAndRecordsErrors(t *testing.T) {
	var mu sync.Mutex
	var received [][]byte
	srv, err := p2p.NewLoopbackServer(func(raw []byte, addr net.Addr) error {
		mu.Lock()
		received = append(received, append([]byte(nil), raw...))
		mu.Unlock()
		if string(raw) == "boom" {
			return errTestBoom
		}
		return nil
	}, 0, 5*time.Second)
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer srv.Stop()
	if err := p2p.SendTo("127.0.0.1", srv.Port, []byte("hello"), 5*time.Second); err != nil {
		t.Fatalf("send hello: %v", err)
	}
	if err := p2p.SendTo("127.0.0.1", srv.Port, []byte("boom"), 5*time.Second); err != nil {
		t.Fatalf("send boom: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(received)
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("received %d messages, want 2", len(received))
	}
	// Each SendTo opens its own TCP connection and the server handles
	// each connection in its own goroutine, so delivery order is not
	// guaranteed: compare as a set, not a sequence.
	got := map[string]bool{string(received[0]): true, string(received[1]): true}
	if !got["hello"] || !got["boom"] {
		t.Fatalf("received = %q, want {hello, boom}", received)
	}
	if errs := srv.Errors(); len(errs) != 1 || errs[0] != errTestBoom {
		t.Fatalf("server errors = %v, want [errTestBoom]", errs)
	}
	if err := srv.Start(); err == nil {
		t.Fatal("starting twice must fail")
	}
}

var errTestBoom = errBoom{}

type errBoom struct{}

func (errBoom) Error() string { return "boom" }
