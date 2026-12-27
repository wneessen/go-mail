// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

// Package testserver provides a simple SMTP test server for the go-mail test suite.
//
// This package is only meant to be used from go-mail's tests.
package testserver

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
)

const (
	unixSocketName = "server.sock"

	smtpCodeReady           = 220
	smtpCodeGoodbye         = 221
	smtpCodeAuthSuccess     = 235
	smtpCodeOkay            = 250
	smtpCodeServerChallenge = 334
	smtpCodeStartData       = 354
	smtpCodeNotAvail        = 421
	smtpCodeActionAborted   = 451
	smtpCodeError           = 500
	smtpCodeSyntaxErr       = 501
	smtpCodeNotImplemented  = 502
	smtpCodeBadCmd          = 503
	smtpCodeUnknownAuth     = 504
	smtpCodeAuthFailed      = 535
	smtpCodeActionNotTaken  = 550
)

// loopbackV4 is the IPv4 loopback address 127.0.0.1.
var loopbackV4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// Config represents the configuration of the SMTP test server.
type Config struct {
	// BufferMutex guards EchoBuffer. It is shared by all connections of the server.
	BufferMutex sync.RWMutex

	// EchoBuffer, if not nil, receives a copy of all lines read from and written to
	// the client. All connections write to the same EchoBuffer, so lines of concurrent
	// connections can interleave.
	EchoBuffer io.Writer

	// ClientClosed receives a value whenever a client closes its connection while the
	// server is waiting to read from it.
	ClientClosed chan struct{}

	// Family is the IP address family the server listens on. Defaults to IPv4.
	// UnixSocket ignores it.
	Family Family

	// FeatureSet sets what features the test server offers to the client.
	FeatureSet string

	// SSLListener makes the server accept implicit TLS connections.
	SSLListener bool

	// UnixSocket makes the server listen on a Unix domain socket.
	UnixSocket bool

	// SupportDSN enables DSN support to the test server.
	SupportDSN bool

	// FailOnDial makes the server greet with "421" and close the connection.
	FailOnDial bool

	// FailOnEHLO makes the server fail on the EHLO command.
	FailOnEHLO bool

	// FailOnHELO makes the server fail on the HELO command.
	FailOnHELO bool

	// CloseAfterEHLO makes the server close the connection right after its reply to the
	// EHLO command, whatever the reply was.
	CloseAfterEHLO bool

	// CloseAfterHELO makes the server close the connection right after its reply to the
	// HELO command, whatever the reply was.
	CloseAfterHELO bool

	// FailOnMailFrom makes the server fail on the MAIL FROM command.
	FailOnMailFrom bool

	// FailOnSMTPUTF8 makes the server fail on a MAIL FROM command with the SMTPUTF8 parameter.
	FailOnSMTPUTF8 bool

	// FailOnRcptTo makes the server fail on the RCPT TO command.
	FailOnRcptTo bool

	// FailOnAuth makes the server fail on the AUTH command.
	FailOnAuth bool

	// FailOnDataInit makes the server fail on the DATA command.
	FailOnDataInit bool

	// FailOnDataClose makes the server fail with a permanent error after the end of the DATA.
	FailOnDataClose bool

	// FailTemp makes the server fail with a temporary error.
	FailTemp bool

	// FailOnNoop makes the server fail on the NOOP command.
	FailOnNoop bool

	// FailOnReset makes the server fail on the RSET command.
	FailOnReset bool

	// FailOnQuit makes the server fail on the QUIT command.
	FailOnQuit bool

	// FailOnSTARTTLS makes the server fail on the STARTTLS command.
	FailOnSTARTTLS bool

	// VRFYUserUnknown makes the server respond to VRFY with an error.
	VRFYUserUnknown bool

	// SimulateShortResponse makes the server respond to QUIT with binary
	// garbage without closing the connection.
	SimulateShortResponse bool

	// TestSCRAM makes the server perform a SCRAM exchange on AUTH, and reject any mechanism that
	// is not SCRAM.
	TestSCRAM bool

	// IsSCRAMPlus makes the SCRAM exchange expect channel binding. A -PLUS mechanism always
	// expects it.
	IsSCRAMPlus bool

	// SCRAMIterations represents the iteration count for the PBKDF2
	SCRAMIterations int

	// HashFunc is the hash function used for the SCRAM exchange. If nil, the hash function of
	// the mechanism is used.
	HashFunc func() hash.Hash

	// SCRAMOmitServerSignature makes the SCRAM exchange answer the client-final message with
	// "235".
	SCRAMOmitServerSignature bool

	// SCRAMEarlyServerSignature makes the SCRAM exchange answer the client-first message with a
	// server signature (v=) instead of a server-first message.
	SCRAMEarlyServerSignature bool

	// SCRAMInvalidServerSignature makes the SCRAM exchange send a wrong server signature (v=).
	SCRAMInvalidServerSignature bool

	// TestNTLMv2 makes the server perform an NTLMv2 exchange.
	TestNTLMv2 bool
}

// Server is a running SMTP test server. It is created with Start.
type Server struct {
	t         testing.TB
	config    *Config
	tlsConfig *tls.Config
	listener  net.Listener
	unixDir   string

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	closed bool

	wg        sync.WaitGroup
	closeOnce sync.Once
}

// New initializes and starts a new SMTP test server with the given Config and returns
// once the server accepts connections.
func New(t testing.TB, config *Config) *Server {
	t.Helper()
	if config == nil {
		t.Fatal("testserver: no server config provided")
	}

	keypair, err := tls.X509KeyPair(LocalhostCert, LocalhostKey)
	if err != nil {
		t.Fatalf("testserver: failed to read TLS keypair: %s", err)
	}
	server := &Server{
		t:         t,
		config:    config,
		tlsConfig: &tls.Config{Certificates: []tls.Certificate{keypair}},
		conns:     make(map[net.Conn]struct{}),
	}

	server.listener, err = server.listen()
	if err != nil {
		t.Fatalf("testserver: failed to listen (family: %s, SSL: %t, Unix: %t): %s", config.Family,
			config.SSLListener, config.UnixSocket, err)
	}

	t.Cleanup(server.Close)
	server.wg.Go(server.serve)
	return server
}

// listen creates the listener for the configured socket type.
func (s *Server) listen() (net.Listener, error) {
	if s.config.UnixSocket {
		return s.listenUnix()
	}
	return s.listenTCP()
}

// listenUnix listens on a Unix domain socket in a new temporary directory.
func (s *Server) listenUnix() (net.Listener, error) {
	dir, err := os.MkdirTemp("", "go-mail-server-*")
	if err != nil {
		return nil, fmt.Errorf("failed to create temp directory: %w", err)
	}
	listener, err := net.Listen("unix", filepath.Join(dir, unixSocketName))
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	s.unixDir = dir
	return listener, nil
}

// listenTCP listens on the loopback address of the configured Family.
func (s *Server) listenTCP() (net.Listener, error) {
	listener, err := s.config.Family.listenTCP()
	if err != nil || !s.config.SSLListener {
		return listener, err
	}
	return tls.NewListener(listener, s.tlsConfig), nil
}

// Addr returns the address the server listens on or the socket path for a
// Unix domain socket.
func (s *Server) Addr() string {
	return s.listener.Addr().String()
}

// Port returns the TCP port the server listens on. It returns 0 for a
// Unix domain socket.
func (s *Server) Port() int {
	return int(s.AddrPort().Port())
}

// AddrPort returns the TCP address the server listens on.
func (s *Server) AddrPort() netip.AddrPort {
	addr, ok := s.listener.Addr().(*net.TCPAddr)
	if !ok {
		return netip.AddrPort{}
	}
	addrPort := addr.AddrPort()
	return netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())
}

// Close stops the server.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		if err := s.listener.Close(); err != nil {
			s.t.Logf("testserver: failed to close listener: %s", err)
		}
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()

		s.wg.Wait()
		if s.unixDir != "" {
			if err := os.RemoveAll(s.unixDir); err != nil {
				s.t.Logf("testserver: failed to remove unix socket directory: %s", err)
			}
		}
	})
}

// serve accepts connections until the listener is closed and handles each of
// them in its own goroutine.
func (s *Server) serve() {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if s.isClosed() || errors.Is(err, net.ErrClosed) {
				return
			}
			s.t.Logf("testserver: failed to accept connection: %s", err)
			continue
		}
		if !s.trackConn(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Go(func() {
			defer s.untrackConn(conn)
			newSession(s, conn).serve()
		})
	}
}

// isClosed reports whether Close has been called.
func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// trackConn registers an active connection. It returns false if the server is
// already closed.
func (s *Server) trackConn(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	s.conns[conn] = struct{}{}
	return true
}

// untrackConn closes the connection and removes it from the set of active
// connections.
func (s *Server) untrackConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
	_ = conn.Close()
}

// session represents the state of a single client connection.
type session struct {
	server *Server
	config *Config
	conn   net.Conn
	reader *bufio.Reader
	writer *bufio.Writer
}

// isClientClose reports whether the connection is closed.
func isClientClose(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET)
}
