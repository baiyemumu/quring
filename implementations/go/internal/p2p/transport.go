// Minimal loopback TCP transport (test / development transport).
// Python counterpart: qam_node/p2p/transport.py — ported rule by rule.
//
// **DEPRECATED (Go Stage 4): this module is explicitly a test /
// development transport, NOT a production transport.** Production
// transport is TLS (tls_transport.go: TLS 1.3 + ML-DSA-65 RPK,
// sigalg 0x0905, the only live track; F234). This module only gives
// the two-node gossip interop test its minimal byte transport when
// --tls is not used: TCP on 127.0.0.1 + a 4-byte big-endian
// length-prefix frame, no encryption, no identity authentication
// (authentication is at the gossip layer: ML-DSA-65 verification +
// replay check, see gossip.go). **Never deploy this module as
// production transport: plaintext, no TLS, no handshake; any
// production use is wrong.** It is kept only as the historical
// reference for the TLS two-node test (twonode_tls_test.go) and for
// tests that do not need a channel.
//
// Framing: each message = uint32be(len) || bytes, single-message cap
// MaxFrameBytes = 2,000,000 + 65,536 (2 MB block cap + envelope /
// signature headroom; over the cap returns an error, never silently
// truncates after the connection drops).
package p2p

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// MaxFrameBytes is the single-frame cap: 2,000,000 + 65,536.
const MaxFrameBytes = 2000000 + 65536

var frameLen = binary.BigEndian

// SendFrame sends one length-prefixed framed message; over the cap
// returns an error.
func SendFrame(conn net.Conn, data []byte) error {
	if len(data) > MaxFrameBytes {
		return fmt.Errorf("p2p: frame too large: %d B > MaxFrameBytes %d", len(data), MaxFrameBytes)
	}
	var hdr [4]byte
	frameLen.PutUint32(hdr[:], uint32(len(data)))
	if _, err := conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := conn.Write(data)
	return err
}

func recvExact(conn net.Conn, n int) ([]byte, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("p2p: connection closed with %d bytes unread: %w", n, err)
	}
	return buf, nil
}

// RecvFrame receives one framed message; timeout == 0 means use the
// connection's own deadline.
//
// A closed peer returns an error; an over-cap length prefix returns
// an error.
func RecvFrame(conn net.Conn, timeout time.Duration) ([]byte, error) {
	if timeout > 0 {
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
	}
	rawLen, err := recvExact(conn, 4)
	if err != nil {
		return nil, err
	}
	length := frameLen.Uint32(rawLen)
	if length > MaxFrameBytes {
		return nil, fmt.Errorf("p2p: frame length prefix too large: %d B > MaxFrameBytes %d", length, MaxFrameBytes)
	}
	return recvExact(conn, int(length))
}

// SendTo sends one message over one connection, then closes (client
// side; test use).
func SendTo(host string, port int, data []byte, timeout time.Duration) error {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return SendFrame(conn, data)
}

// LoopbackServer is a minimal loopback TCP server (test use): it
// listens on 127.0.0.1 on one port, reads framed messages per
// connection, and calls OnMessage(raw, addr) for each.
//
// When OnMessage returns an error it is appended to Errors and serving
// continues (the server is not killed — tests must see the error,
// not lose the connection); Stop closes the listener and waits for
// the accept loop to end. Port 0 means the system assigns one; read
// Port afterwards.
type LoopbackServer struct {
	OnMessage func(raw []byte, addr net.Addr) error
	Host      string
	Port      int
	Timeout   time.Duration

	mu     sync.Mutex
	errors []error

	listener net.Listener
	stopCh   chan struct{}
	doneCh   chan struct{}
	started  bool
}

// NewLoopbackServer binds 127.0.0.1:port (0 = system-assigned) and
// returns the server, unstarted. Call Start, then Stop.
func NewLoopbackServer(onMessage func(raw []byte, addr net.Addr) error, port int, timeout time.Duration) (*LoopbackServer, error) {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)))
	if err != nil {
		return nil, err
	}
	return &LoopbackServer{
		OnMessage: onMessage,
		Host:      "127.0.0.1",
		Port:      ln.Addr().(*net.TCPAddr).Port,
		Timeout:   timeout,
		listener:  ln,
		stopCh:    make(chan struct{}),
		doneCh:    make(chan struct{}),
	}, nil
}

// Errors returns the recorded handler errors (a copy).
func (s *LoopbackServer) Errors() []error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]error(nil), s.errors...)
}

// Start launches the accept loop. Calling Start twice returns an error.
func (s *LoopbackServer) Start() error {
	if s.started {
		return fmt.Errorf("p2p: LoopbackServer already started")
	}
	s.started = true
	go s.serve()
	return nil
}

func (s *LoopbackServer) serve() {
	defer close(s.doneCh)
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			select {
			case <-s.stopCh:
				return
			default:
				return
			}
		}
		go s.handleConn(conn)
	}
}

func (s *LoopbackServer) handleConn(conn net.Conn) {
	defer conn.Close()
	remote := conn.RemoteAddr()
	for {
		select {
		case <-s.stopCh:
			return
		default:
		}
		raw, err := RecvFrame(conn, s.Timeout)
		if err != nil {
			return
		}
		if err := s.OnMessage(raw, remote); err != nil {
			s.mu.Lock()
			s.errors = append(s.errors, err)
			s.mu.Unlock()
		}
	}
}

// Stop stops serving and waits for the accept loop to end.
func (s *LoopbackServer) Stop() {
	close(s.stopCh)
	_ = s.listener.Close()
	<-s.doneCh
}
