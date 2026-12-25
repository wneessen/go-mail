// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package testserver

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/textproto"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/wneessen/go-mail/smtp"
)

const testFeatureSet = "250-AUTH PLAIN\r\n250-8BITMIME\r\n250-DSN\r\n250-STARTTLS\r\n250 SMTPUTF8"

var (
	testTimeout = time.Second * 5
	families    = []Family{IPv4, IPv6}
)

// dial connects to the server, reads the greeting and returns the textproto connection.
func dial(t *testing.T, server *Server) *textproto.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", server.Addr(), time.Second)
	if err != nil {
		t.Fatalf("failed to dial test server: %s", err)
	}
	return newTextprotoConn(t, conn)
}

// newTextprotoConn wraps conn in a textproto.Conn with a deadline, registers its
// cleanup and reads
// the greeting.
func newTextprotoConn(t *testing.T, conn net.Conn) *textproto.Conn {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(testTimeout)); err != nil {
		t.Fatalf("failed to set deadline: %s", err)
	}
	textProto := textproto.NewConn(conn)
	t.Cleanup(func() { _ = textProto.Close() })
	if _, _, err := textProto.ReadResponse(smtpCodeReady); err != nil {
		t.Fatalf("failed to read greeting: %s", err)
	}
	return textProto
}

// cmd sends a command and returns the response code and message.
func cmd(t *testing.T, textProto *textproto.Conn, format string, args ...any) (int, string) {
	t.Helper()
	id, err := textProto.Cmd(format, args...)
	if err != nil {
		t.Fatalf("failed to send command: %s", err)
	}
	textProto.StartResponse(id)
	defer textProto.EndResponse(id)
	code, msg, err := textProto.ReadResponse(0)
	if err != nil {
		if _, ok := errors.AsType[*textproto.Error](err); !ok {
			t.Fatalf("failed to read command response: %s", err)
		}
	}
	return code, msg
}

// clientTLSConfig returns a TLS client config that trusts the test server certificate.
func clientTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(LocalhostCert) {
		t.Fatal("failed to add test certificate to cert pool")
	}
	return &tls.Config{RootCAs: pool, ServerName: "example.com"}
}

// waitClientClosed waits for a signal on the given channel.
func waitClientClosed(t *testing.T, ch chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Error("expected client closed notification, got none")
	}
}

// forEachFamily runs a given function as a subtest for each address
// family. A family whose loopback address is not available on the host
// is skipped.
func forEachFamily(t *testing.T, fn func(t *testing.T, family Family)) {
	t.Helper()
	for _, family := range families {
		t.Run(family.String(), func(t *testing.T) {
			requireFamily(t, family)
			fn(t, family)
		})
	}
}

// requireFamily skips the test if the host cannot listen on the loopback address of the family.
func requireFamily(t *testing.T, family Family) {
	t.Helper()
	listener, err := family.listenTCP()
	if err != nil {
		t.Skipf("%s loopback address not available: %s", family, err)
	}
	_ = listener.Close()
}

func TestFamily(t *testing.T) {
	tests := []struct {
		family   Family
		wantName string
		wantAddr netip.AddrPort
	}{
		{IPv4, "IPv4", netip.MustParseAddrPort("127.0.0.1:0")},
		{IPv6, "IPv6", netip.MustParseAddrPort("[::1]:0")},
	}
	for _, tt := range tests {
		t.Run(tt.wantName, func(t *testing.T) {
			if tt.family.String() != tt.wantName {
				t.Errorf("expected family name %q, got: %q", tt.wantName, tt.family.String())
			}
			addr, err := tt.family.listenAddr()
			if err != nil {
				t.Fatalf("failed to get listen address: %s", err)
			}
			if addr != tt.wantAddr {
				t.Errorf("expected listen address %s, got: %s", tt.wantAddr, addr)
			}
		})
	}
	t.Run("no family defaults to IPv4", func(t *testing.T) {
		var family Family
		if family != IPv4 {
			t.Errorf("expected default to be IPv4, got: %s", family)
		}
	})
	t.Run("unsupported family", func(t *testing.T) {
		family := Family(99)
		want := "Family(99)"
		if family.String() != want {
			t.Errorf("expected family name %q, got: %q", want, family.String())
		}
		if _, err := family.listenAddr(); err == nil {
			t.Error("expected listen address for unsupported family to fail")
		}
	})
}

func TestStart(t *testing.T) {
	t.Run("listens on IPv4 by default", func(t *testing.T) {
		server := New(t, &Config{})
		if addr := server.AddrPort().Addr(); addr != loopbackV4 {
			t.Errorf("expected server to listen on %s by default, got: %s", loopbackV4, addr)
		}
	})
	forEachFamily(t, func(t *testing.T, family Family) {
		t.Run("listens on a free TCP port on the loopback address", func(t *testing.T) {
			server := New(t, &Config{Family: family})
			if server.Port() <= 0 {
				t.Errorf("expected a port greater than 0, got: %d", server.Port())
			}
			addrPort, err := netip.ParseAddrPort(server.Addr())
			if err != nil {
				t.Fatalf("failed to parse server address: %s", err)
			}
			if addrPort != server.AddrPort() {
				t.Errorf("expected Addr() %s to match AddrPort() %s", addrPort, server.AddrPort())
			}
			addr := addrPort.Addr()
			if !addr.IsLoopback() {
				t.Errorf("expected server to listen on a loopback address, got: %s", addr)
			}
			if addr.Is4() != (family == IPv4) {
				t.Errorf("expected server to listen on an %s address, got: %s", family, addr)
			}
			if int(addrPort.Port()) != server.Port() {
				t.Errorf("expected address port %d to match Port() %d", addrPort.Port(), server.Port())
			}
			_ = dial(t, server)
		})
		t.Run("multiple servers get different ports", func(t *testing.T) {
			server1 := New(t, &Config{Family: family})
			server2 := New(t, &Config{Family: family})
			if server1.Port() == server2.Port() {
				t.Errorf("expected different ports, both got: %d", server1.Port())
			}
		})
		t.Run("SSL listener", func(t *testing.T) {
			server := New(t, &Config{Family: family, SSLListener: true, FeatureSet: testFeatureSet})
			conn, err := tls.Dial("tcp", server.Addr(), clientTLSConfig(t))
			if err != nil {
				t.Fatalf("failed to dial TLS test server: %s", err)
			}
			textProto := newTextprotoConn(t, conn)
			if code, _ := cmd(t, textProto, "EHLO localhost"); code != smtpCodeOkay {
				t.Errorf("expected EHLO to succeed, got: %d", code)
			}
		})
		t.Run("fail on dial", func(t *testing.T) {
			server := New(t, &Config{Family: family, FailOnDial: true})
			conn, err := net.DialTimeout("tcp", server.Addr(), time.Second)
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			textProto := textproto.NewConn(conn)
			t.Cleanup(func() { _ = textProto.Close() })
			if _, _, err = textProto.ReadResponse(smtpCodeReady); err == nil {
				t.Fatal("expected greeting to fail")
			}
			var protoErr *textproto.Error
			if !errors.As(err, &protoErr) || protoErr.Code != smtpCodeNotAvail {
				t.Errorf("expected: %d greeting, got: %s", smtpCodeNotAvail, err)
			}
		})
	})
	t.Run("Unix socket ignores family", func(t *testing.T) {
		server := New(t, &Config{UnixSocket: true, Family: Family(99)})
		if filepath.Base(server.Addr()) != unixSocketName {
			t.Errorf("expected socket name %q, got: %s", unixSocketName, server.Addr())
		}
	})
	t.Run("Unix socket listener", func(t *testing.T) {
		server := New(t, &Config{UnixSocket: true, FeatureSet: testFeatureSet})
		if server.Port() != 0 {
			t.Errorf("expected port 0 for Unix socket, got: %d", server.Port())
		}
		if server.AddrPort().IsValid() {
			t.Errorf("expected zero AddrPort for Unix socket, got: %s", server.AddrPort())
		}
		if filepath.Base(server.Addr()) != unixSocketName {
			t.Errorf("expected socket name %q, got: %s", unixSocketName, server.Addr())
		}
		conn, err := net.DialTimeout("unix", server.Addr(), time.Second)
		if err != nil {
			t.Fatalf("failed to dial Unix socket test server: %s", err)
		}
		textProto := newTextprotoConn(t, conn)
		if code, _ := cmd(t, textProto, "EHLO localhost"); code != smtpCodeOkay {
			t.Errorf("expected EHLO to succeed, got: %d", code)
		}
		_ = textProto.Close()

		dir := filepath.Dir(server.Addr())
		server.Close()
		if _, err = os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected Unix socket directory to be removed on close, got: %v", err)
		}
	})
}

func TestServer_cmd(t *testing.T) {
	tests := []struct {
		name     string
		config   *Config
		command  string
		wantCode int
		wantMsg  string
	}{
		{
			"EHLO with feature set", &Config{FeatureSet: testFeatureSet}, "EHLO localhost", smtpCodeOkay,
			"localhost.localdomain\nAUTH PLAIN\n8BITMIME\nDSN\nSTARTTLS\nSMTPUTF8",
		},
		{"EHLO without feature set", &Config{}, "EHLO localhost", smtpCodeOkay, "localhost.localdomain"},
		{"EHLO without hostname", &Config{}, "EHLO", smtpCodeSyntaxErr, "Syntax: EHLO hostname"},
		{"EHLO fails", &Config{FailOnEHLO: true}, "EHLO localhost", smtpCodeError, "5.5.2 Error: fail on EHLO"},
		{"EHLO succeeds with FailOnHelo", &Config{FailOnHELO: true}, "EHLO localhost", smtpCodeOkay, ""},
		{"HELO with feature set", &Config{FeatureSet: testFeatureSet}, "HELO localhost", smtpCodeOkay, ""},
		{"HELO without feature set", &Config{}, "HELO localhost", smtpCodeOkay, "localhost.localdomain"},
		{"HELO without hostname", &Config{}, "HELO", smtpCodeSyntaxErr, "Syntax: HELO hostname"},
		{"HELO fails", &Config{FailOnHELO: true}, "HELO localhost", smtpCodeError, "5.5.2 Error: fail on HELO"},
		{"HELO succeeds with FailOnEhlo", &Config{FailOnEHLO: true}, "HELO localhost", smtpCodeOkay, ""},
		{"MAIL FROM valid", &Config{}, "MAIL FROM:<valid-from@domain.tld>", smtpCodeOkay, "2.0.0 OK"},
		{
			"MAIL FROM valid with params", &Config{}, "MAIL FROM:<valid-from@domain.tld> BODY=8BITMIME SMTPUTF8",
			smtpCodeOkay, "",
		},
		{"MAIL FROM valid with UTF-8", &Config{}, "MAIL FROM:<valid-from+📧@domain.tld> SMTPUTF8", smtpCodeOkay, ""},
		{
			"MAIL FROM invalid local part", &Config{}, "MAIL FROM:<invalid@domain.tld>", smtpCodeBadCmd,
			"5.1.2 Invalid from: <invalid@domain.tld>",
		},
		{"MAIL FROM invalid domain", &Config{}, "MAIL FROM:<valid-from@example.com>", smtpCodeBadCmd, ""},
		{"MAIL FROM invalid address", &Config{}, "MAIL FROM:<invalid>", smtpCodeBadCmd, ""},
		{"MAIL FROM with DSN", &Config{SupportDSN: true}, "MAIL FROM:<valid-from@domain.tld> RET=FULL", smtpCodeOkay, ""},
		{"MAIL FROM with DSN unsupported", &Config{}, "MAIL FROM:<valid-from@domain.tld> RET=FULL", smtpCodeBadCmd, ""},
		{
			"MAIL FROM fails", &Config{FailOnMailFrom: true}, "MAIL FROM:<valid-from@domain.tld>", smtpCodeError,
			"5.5.2 Error: fail on MAIL FROM",
		},
		{
			"MAIL FROM fails on SMTPUTF8", &Config{FailOnSMTPUTF8: true},
			"MAIL FROM:<valid-from@domain.tld> SMTPUTF8", 502, "5.3.3 Command not implemented",
		},
		{
			"MAIL FROM without SMTPUTF8 succeeds with FailOnSMTPUTF8", &Config{FailOnSMTPUTF8: true},
			"MAIL FROM:<valid-from@domain.tld>", smtpCodeOkay, "",
		},
		{"RCPT TO valid", &Config{}, "RCPT TO:<valid-to@domain.tld>", smtpCodeOkay, "2.0.0 OK"},
		{
			"RCPT TO invalid", &Config{}, "RCPT TO:<invalid@domain.tld>", smtpCodeError,
			"5.1.2 Invalid to: <invalid@domain.tld>",
		},
		{
			"RCPT TO with DSN", &Config{SupportDSN: true}, "RCPT TO:<valid-to@domain.tld> NOTIFY=FAILURE,SUCCESS",
			smtpCodeOkay, "",
		},
		{
			"RCPT TO fails", &Config{FailOnRcptTo: true}, "RCPT TO:<valid-to@domain.tld>", smtpCodeError,
			"5.5.2 Error: fail on RCPT TO",
		},
		{"AUTH succeeds", &Config{}, "AUTH PLAIN AHRvbmkAdGVzdGVy", 235, "2.7.0 Authentication successful"},
		{
			"AUTH fails", &Config{FailOnAuth: true}, "AUTH PLAIN AHRvbmkAdGVzdGVy", 535,
			"5.7.8 Error: authentication failed",
		},
		{"AUTH SCRAM with unknown mechanism", &Config{TestSCRAM: true}, "AUTH PLAIN", 504, ""},
		{"AUTH SCRAM without mechanism", &Config{TestSCRAM: true}, "AUTH", 504, ""},
		{"AUTH NTLM with unknown mechanism", &Config{TestNTLMv2: true}, "AUTH PLAIN foo", 504, ""},
		{"AUTH NTLM without initial response", &Config{TestNTLMv2: true}, "AUTH NTLM", 535, ""},
		{"DATA fails", &Config{FailOnDataInit: true}, "DATA", smtpCodeBadCmd, "5.5.1 Error: fail on DATA init"},
		{"NOOP", &Config{}, "NOOP", smtpCodeOkay, "2.0.0 OK"},
		{"NOOP fails", &Config{FailOnNoop: true}, "NOOP", smtpCodeError, "5.0.0 Error: fail on NOOP"},
		{"cancel (*)", &Config{}, "*", smtpCodeOkay, "2.0.0 OK"},
		{"VRFY", &Config{}, "VRFY toni.tester@example.com", smtpCodeOkay, "2.0.0 Ok: toni.tester@example.com OK"},
		{"VRFY without argument", &Config{}, "VRFY", smtpCodeError, "5.0.0 Error: invalid syntax for VRFY"},
		{
			"VRFY user unknown", &Config{VRFYUserUnknown: true}, "VRFY toni.tester@example.com", 550,
			"5.1.1 User unknown",
		},
		{"RSET", &Config{}, "RSET", smtpCodeOkay, "2.0.0 OK"},
		{"RSET fails", &Config{FailOnReset: true}, "RSET", smtpCodeError, "5.1.2 Error: reset failed"},
		{"QUIT", &Config{}, "QUIT", smtpCodeGoodbye, "2.0.0 Bye"},
		{"QUIT fails", &Config{FailOnQuit: true}, "QUIT", smtpCodeError, "5.1.2 Error: quit failed"},
		{"STARTTLS fails", &Config{FailOnSTARTTLS: true}, "STARTTLS", smtpCodeError, "5.1.2 Error: starttls failed"},
		{"unknown command", &Config{}, "FOO bar", smtpCodeError, "5.5.2 Error: bad syntax: FOO bar"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := New(t, tt.config)
			textProto := dial(t, server)
			code, msg := cmd(t, textProto, "%s", tt.command)
			if code != tt.wantCode {
				t.Errorf("expected response code %d, got: %d (%s)", tt.wantCode, code, msg)
			}
			if tt.wantMsg != "" && msg != tt.wantMsg {
				t.Errorf("expected response message %q, got: %q", tt.wantMsg, msg)
			}
		})
	}
}

func TestServer_DATA(t *testing.T) {
	tests := []struct {
		name     string
		config   *Config
		wantCode int
		wantMsg  string
	}{
		{"succeeds", &Config{}, smtpCodeOkay, "2.0.0 Ok: queued as 1234567890"},
		{"fails permanently on close", &Config{FailOnDataClose: true}, smtpCodeError, "5.0.0 Error during DATA transmission"},
		{"fails temporarily on close", &Config{FailTemp: true}, 451, "4.3.0 Error: fail on DATA close"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := New(t, tt.config)
			textProto := dial(t, server)
			if code, msg := cmd(t, textProto, "DATA"); code != 354 {
				t.Fatalf("expected DATA to return 354, got: %d (%s)", code, msg)
			}
			code, msg := cmd(t, textProto, "Subject: test\r\n\r\ntest mail\r\n.")
			if code != tt.wantCode {
				t.Errorf("expected response code %d, got: %d (%s)", tt.wantCode, code, msg)
			}
			if msg != tt.wantMsg {
				t.Errorf("expected response message %q, got: %q", tt.wantMsg, msg)
			}
			if code, _ = cmd(t, textProto, "NOOP"); code != smtpCodeOkay {
				t.Errorf("expected session to continue after DATA, NOOP returned: %d", code)
			}
		})
	}
}

func TestServer_QUIT(t *testing.T) {
	t.Run("connection is closed after QUIT", func(t *testing.T) {
		server := New(t, &Config{})
		textProto := dial(t, server)
		if code, _ := cmd(t, textProto, "QUIT"); code != smtpCodeGoodbye {
			t.Fatalf("expected QUIT to return %d, got: %d", smtpCodeGoodbye, code)
		}
		if _, err := textProto.ReadLine(); err == nil {
			t.Error("expected connection to be closed after QUIT")
		}
	})
	t.Run("session continues after failed QUIT", func(t *testing.T) {
		server := New(t, &Config{FailOnQuit: true})
		textProto := dial(t, server)
		_, _ = cmd(t, textProto, "QUIT")
		if code, _ := cmd(t, textProto, "NOOP"); code != smtpCodeOkay {
			t.Errorf("expected session to continue after failed QUIT, NOOP returned: %d", code)
		}
	})
	t.Run("simulate short response", func(t *testing.T) {
		server := New(t, &Config{SimulateShortResponse: true})
		textProto := dial(t, server)
		if err := textProto.PrintfLine("QUIT"); err != nil {
			t.Fatalf("failed to send QUIT: %s", err)
		}
		// The binary garbage contains a LF (\x0a), so the response spans two lines.
		for _, want := range []string{"\x00\x00\x00\x1a\x00\x00\x00", "\x00\x00\x00\x00\x00\x00\x00\x00221 Bye."} {
			line, err := textProto.ReadLine()
			if err != nil {
				t.Fatalf("failed to read QUIT response: %s", err)
			}
			if line != want {
				t.Errorf("expected QUIT response line %q, got: %q", want, line)
			}
		}
		if code, _ := cmd(t, textProto, "NOOP"); code != smtpCodeOkay {
			t.Errorf("expected session to continue after short response, NOOP returned: %d", code)
		}
	})
}

func TestServer_CloseAfterHello(t *testing.T) {
	tests := []struct {
		name       string
		config     *Config
		command    string
		wantCode   int
		wantClosed bool
	}{
		{"EHLO closes with CloseAfterEHLO", &Config{CloseAfterEHLO: true}, "EHLO localhost", smtpCodeOkay, true},
		{
			"EHLO with feature set closes with CloseAfterEHLO", &Config{FeatureSet: testFeatureSet, CloseAfterEHLO: true},
			"EHLO localhost", smtpCodeOkay, true,
		},
		{
			"failed EHLO closes with CloseAfterEHLO", &Config{FailOnEHLO: true, CloseAfterEHLO: true},
			"EHLO localhost", smtpCodeError, true,
		},
		{"EHLO syntax error closes with CloseAfterEHLO", &Config{CloseAfterEHLO: true}, "EHLO", smtpCodeSyntaxErr, true},
		{"EHLO does not close with CloseAfterHELO", &Config{CloseAfterHELO: true}, "EHLO localhost", smtpCodeOkay, false},
		{"HELO closes with CloseAfterHELO", &Config{CloseAfterHELO: true}, "HELO localhost", smtpCodeOkay, true},
		{
			"failed HELO closes with CloseAfterHELO", &Config{FailOnHELO: true, CloseAfterHELO: true},
			"HELO localhost", smtpCodeError, true,
		},
		{"HELO syntax error closes with CloseAfterHELO", &Config{CloseAfterHELO: true}, "HELO", smtpCodeSyntaxErr, true},
		{"HELO does not close with CloseAfterEHLO", &Config{CloseAfterEHLO: true}, "HELO localhost", smtpCodeOkay, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := New(t, tt.config)
			textProto := dial(t, server)
			if code, msg := cmd(t, textProto, "%s", tt.command); code != tt.wantCode {
				t.Fatalf("expected response code %d, got: %d (%s)", tt.wantCode, code, msg)
			}
			if !tt.wantClosed {
				if code, _ := cmd(t, textProto, "NOOP"); code != smtpCodeOkay {
					t.Errorf("expected session to continue, NOOP returned: %d", code)
				}
				return
			}
			if _, err := textProto.ReadLine(); !errors.Is(err, io.EOF) {
				t.Errorf("expected connection to be closed after %s, got: %v", tt.command, err)
			}
		})
	}
	t.Run("smtp client gets EOF instead of hanging on an unterminated EHLO reply", func(t *testing.T) {
		server := New(t, &Config{FeatureSet: "250-DSN\r\n250-STARTTLS", CloseAfterEHLO: true})
		client, err := smtp.Dial(server.Addr())
		if err != nil {
			t.Fatalf("failed to dial test server: %s", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		if err = client.Hello("localhost"); !errors.Is(err, io.EOF) {
			t.Errorf("expected EHLO to fail with EOF, got: %v", err)
		}
	})
	t.Run("smtp client falls back to HELO and the connection is closed after it", func(t *testing.T) {
		server := New(t, &Config{FailOnEHLO: true, CloseAfterHELO: true})
		client, err := smtp.Dial(server.Addr())
		if err != nil {
			t.Fatalf("failed to dial test server: %s", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		if err = client.Hello("localhost"); err != nil {
			t.Fatalf("expected HELO fallback to succeed, got: %s", err)
		}
		if err = client.Noop(); err == nil {
			t.Error("expected NOOP to fail on the closed connection")
		}
	})
}

func TestServer_STARTTLS(t *testing.T) {
	forEachFamily(t, func(t *testing.T, family Family) {
		t.Run("upgrade to TLS succeeds", func(t *testing.T) {
			server := New(t, &Config{Family: family, FeatureSet: testFeatureSet})
			conn, err := net.DialTimeout("tcp", server.Addr(), time.Second)
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			textProto := newTextprotoConn(t, conn)
			if code, _ := cmd(t, textProto, "STARTTLS"); code != smtpCodeReady {
				t.Fatalf("expected STARTTLS to return %d, got: %d", smtpCodeReady, code)
			}
			tlsConn := tls.Client(conn, clientTLSConfig(t))
			if err = tlsConn.Handshake(); err != nil {
				t.Fatalf("TLS handshake failed: %s", err)
			}
			tlsTextProto := textproto.NewConn(tlsConn)
			t.Cleanup(func() { _ = tlsTextProto.Close() })
			code, msg := cmd(t, tlsTextProto, "EHLO localhost")
			if code != smtpCodeOkay {
				t.Errorf("expected EHLO via TLS to succeed, got: %d (%s)", code, msg)
			}
		})
		t.Run("failed TLS handshake notifies about client close", func(t *testing.T) {
			config := &Config{Family: family, FeatureSet: testFeatureSet, ClientClosed: make(chan struct{}, 1)}
			server := New(t, config)
			conn, err := net.DialTimeout("tcp", server.Addr(), time.Second)
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			textProto := newTextprotoConn(t, conn)
			if code, _ := cmd(t, textProto, "STARTTLS"); code != smtpCodeReady {
				t.Fatalf("expected STARTTLS to return %d, got: %d", smtpCodeReady, code)
			}
			// The client does not trust the test server certificate.
			tlsConn := tls.Client(conn, &tls.Config{ServerName: "example.com"})
			if err = tlsConn.Handshake(); err == nil {
				t.Fatal("expected TLS handshake with untrusted certificate to fail")
			}
			_ = conn.Close()
			waitClientClosed(t, config.ClientClosed)
		})
	})
}

func TestServer_Client_Close(t *testing.T) {
	t.Run("client closes while server waits for a command", func(t *testing.T) {
		config := &Config{ClientClosed: make(chan struct{}, 1)}
		server := New(t, config)
		textProto := dial(t, server)
		_ = textProto.Close()
		waitClientClosed(t, config.ClientClosed)
	})
	t.Run("client closes during DATA", func(t *testing.T) {
		config := &Config{ClientClosed: make(chan struct{}, 1)}
		server := New(t, config)
		textProto := dial(t, server)
		if code, _ := cmd(t, textProto, "DATA"); code != 354 {
			t.Fatalf("expected DATA to return 354, got: %d", code)
		}
		_ = textProto.Close()
		waitClientClosed(t, config.ClientClosed)
	})
}

func TestServer_EchoBuffer(t *testing.T) {
	echoBuffer := bytes.NewBuffer(nil)
	config := &Config{EchoBuffer: echoBuffer, FeatureSet: "250 8BITMIME"}
	server := New(t, config)
	textProto := dial(t, server)
	_, _ = cmd(t, textProto, "EHLO localhost")
	_, _ = cmd(t, textProto, "QUIT")

	expected := fmt.Sprintf("%d go-mail test server ready ESMTP\r\n"+
		"EHLO localhost\r\n"+
		"%d-localhost.localdomain\r\n%d 8BITMIME\r\n"+
		"QUIT\r\n"+
		"%d 2.0.0 Bye\r\n", smtpCodeReady, smtpCodeOkay, smtpCodeOkay, smtpCodeGoodbye)
	config.BufferMutex.RLock()
	got := echoBuffer.String()
	config.BufferMutex.RUnlock()
	if got != expected {
		t.Errorf("echo buffer mismatch\nexpected: %q\ngot:      %q", expected, got)
	}
}

func TestServer_Auth(t *testing.T) {
	forEachFamily(t, func(t *testing.T, family Family) {
		t.Run("SCRAM-SHA-256", func(t *testing.T) {
			server := New(t, &Config{
				Family:     family,
				FeatureSet: "250-AUTH SCRAM-SHA-256\r\n250 8BITMIME",
				TestSCRAM:  true,
				HashFunc:   sha256.New,
			})
			client, err := smtp.Dial(server.Addr())
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if err = client.Auth(smtp.ScramSHA256Auth("username", "password")); err != nil {
				t.Errorf("SCRAM-SHA-256 auth failed: %s", err)
			}
			if err = client.Noop(); err != nil {
				t.Errorf("expected session to continue after auth, NOOP failed: %s", err)
			}
		})
		t.Run("NTLMv2", func(t *testing.T) {
			server := New(t, &Config{
				Family:     family,
				FeatureSet: "250-AUTH NTLM\r\n250 8BITMIME",
				TestNTLMv2: true,
			})
			client, err := smtp.Dial(server.Addr())
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if err = client.Auth(smtp.NTLMAuth("toni.tester", "Passw0rd!", "EXCHANGE")); err != nil {
				t.Errorf("NTLMv2 auth failed: %s", err)
			}
			if err = client.Noop(); err != nil {
				t.Errorf("expected session to continue after auth, NOOP failed: %s", err)
			}
		})
		t.Run("NTLMv2 with wrong password", func(t *testing.T) {
			server := New(t, &Config{
				Family:     family,
				FeatureSet: "250-AUTH NTLM\r\n250 8BITMIME",
				TestNTLMv2: true,
			})
			client, err := smtp.Dial(server.Addr())
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			t.Cleanup(func() { _ = client.Close() })
			if err = client.Auth(smtp.NTLMAuth("toni.tester", "wrong", "EXCHANGE")); err == nil {
				t.Error("expected NTLMv2 auth with wrong password to fail")
			}
		})
	})
}

func TestServer_Concurrency(t *testing.T) {
	forEachFamily(t, func(t *testing.T, family Family) {
		t.Run("handles concurrent connections", func(t *testing.T) {
			const clients = 10
			server := New(t, &Config{Family: family, FeatureSet: testFeatureSet})

			// Open all connections first. With a server that handles connections one after another,
			// only the first client would receive a greeting.
			conns := make([]*textproto.Conn, clients)
			var wg sync.WaitGroup
			for i := range clients {
				wg.Go(func() {
					conn, err := net.DialTimeout("tcp", server.Addr(), time.Second)
					if err != nil {
						t.Errorf("failed to dial test server: %s", err)
						return
					}
					_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
					textProto := textproto.NewConn(conn)
					if _, _, err = textProto.ReadResponse(smtpCodeReady); err != nil {
						t.Errorf("client %d failed to read greeting: %s", i, err)
					}
					conns[i] = textProto
				})
			}
			wg.Wait()
			t.Cleanup(func() {
				for _, textProto := range conns {
					if textProto != nil {
						_ = textProto.Close()
					}
				}
			})
			if t.Failed() {
				return
			}

			for i, textProto := range conns {
				wg.Go(func() {
					for _, command := range []string{
						"EHLO localhost", "MAIL FROM:<valid-from@domain.tld>",
						"RCPT TO:<valid-to@domain.tld>", "NOOP",
					} {
						id, err := textProto.Cmd("%s", command)
						if err != nil {
							t.Errorf("client %d failed to send %q: %s", i, command, err)
							return
						}
						textProto.StartResponse(id)
						_, _, err = textProto.ReadResponse(smtpCodeOkay)
						textProto.EndResponse(id)
						if err != nil {
							t.Errorf("client %d: %q failed: %s", i, command, err)
							return
						}
					}
				})
			}
			wg.Wait()
		})
		t.Run("STARTTLS on one connection does not affect others", func(t *testing.T) {
			server := New(t, &Config{Family: family, FeatureSet: testFeatureSet})
			conn, err := net.DialTimeout("tcp", server.Addr(), time.Second)
			if err != nil {
				t.Fatalf("failed to dial test server: %s", err)
			}
			textProto := newTextprotoConn(t, conn)
			if code, _ := cmd(t, textProto, "STARTTLS"); code != smtpCodeReady {
				t.Fatalf("expected STARTTLS to return %d, got: %d", smtpCodeReady, code)
			}
			tlsConn := tls.Client(conn, clientTLSConfig(t))
			if err = tlsConn.Handshake(); err != nil {
				t.Fatalf("TLS handshake failed: %s", err)
			}

			textProto2 := dial(t, server)
			if code, _ := cmd(t, textProto2, "EHLO localhost"); code != smtpCodeOkay {
				t.Errorf("expected EHLO on second connection to succeed, got: %d", code)
			}
		})
	})
}

func TestServer_Close(t *testing.T) {
	forEachFamily(t, func(t *testing.T, family Family) {
		t.Run("closes active connections", func(t *testing.T) {
			server := New(t, &Config{Family: family})
			textProto := dial(t, server)
			server.Close()
			if _, err := textProto.ReadLine(); err == nil {
				t.Error("expected active connection to be closed")
			}
		})
		t.Run("stops accepting connections", func(t *testing.T) {
			server := New(t, &Config{Family: family})
			addr := server.Addr()
			server.Close()
			conn, err := net.DialTimeout("tcp", addr, time.Second)
			if err == nil {
				_ = conn.Close()
				t.Error("expected dial to closed server to fail")
			}
		})
		t.Run("can be called multiple times", func(t *testing.T) {
			server := New(t, &Config{Family: family})
			server.Close()
			server.Close()
		})
	})
}
