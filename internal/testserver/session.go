// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package testserver

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"strings"
)

// newSession returns a new session for the given connection.
func newSession(server *Server, conn net.Conn) *session {
	return &session{
		server: server,
		config: server.config,
		conn:   conn,
		reader: bufio.NewReader(conn),
		writer: bufio.NewWriter(conn),
	}
}

// serve greets the client and handles its commands until the client
// quits or the connection is closed.
func (s *session) serve() {
	if s.config.FailOnDial {
		s.writeLinef("%d 4.4.1 Service not available", smtpCodeNotAvail)
		return
	}
	s.writeLinef("%d go-mail test server ready ESMTP", smtpCodeReady)

	for {
		data, err := s.reader.ReadString('\n')
		if err != nil {
			if isClientClose(err) {
				s.notifyClientClosed()
			}
			return
		}
		s.echof("%s", data)
		if !s.handleCommand(strings.TrimSpace(data)) {
			return
		}
	}
}

// handleCommand handles a single SMTP command. Returns false if the session
// has to end.
func (s *session) handleCommand(data string) bool {
	switch {
	case strings.HasPrefix(data, "HELO"):
		s.handleHello(data, "HELO", s.config.FailOnHELO)
		return !s.config.CloseAfterHELO
	case strings.HasPrefix(data, "EHLO"):
		s.handleHello(data, "EHLO", s.config.FailOnEHLO)
		return !s.config.CloseAfterEHLO
	case strings.HasPrefix(data, "MAIL FROM:"):
		s.handleMailFrom(data)
	case strings.HasPrefix(data, "RCPT TO:"):
		s.handleRcptTo(data)
	case strings.HasPrefix(data, "AUTH"):
		s.handleAuth(data)
	case strings.EqualFold(data, "DATA"):
		return s.handleData()
	case strings.EqualFold(data, "noop"), data == "*":
		if s.config.FailOnNoop {
			s.writeLinef("%d 5.0.0 Error: fail on NOOP", smtpCodeError)
			break
		}
		s.writeOK()
	case strings.HasPrefix(data, "VRFY"):
		s.handleVrfy(data)
	case strings.EqualFold(data, "rset"):
		if s.config.FailOnReset {
			s.writeLinef("%d 5.1.2 Error: reset failed", smtpCodeError)
			break
		}
		s.writeOK()
	case strings.EqualFold(data, "quit"):
		return s.handleQuit()
	case strings.EqualFold(data, "starttls"):
		return s.handleStartTLS()
	default:
		s.writeLinef("%d 5.5.2 Error: bad syntax: %s", smtpCodeError, data)
	}
	return true
}

// handleHello handles the EHLO and HELO commands.
func (s *session) handleHello(data, command string, fail bool) {
	if len(strings.Split(data, " ")) != 2 {
		s.writeLinef("%d Syntax: %s hostname", smtpCodeSyntaxErr, command)
		return
	}
	if fail {
		s.writeLinef("%d 5.5.2 Error: fail on %s", smtpCodeError, command)
		return
	}
	if s.config.FeatureSet != "" {
		s.writeLinef("%d-localhost.localdomain\r\n%s", smtpCodeOkay, s.config.FeatureSet)
		return
	}
	s.writeLinef("%d localhost.localdomain", smtpCodeOkay)
}

// handleMailFrom handles the MAIL FROM command.
func (s *session) handleMailFrom(data string) {
	if s.config.FailOnMailFrom {
		s.writeLinef("%d 5.5.2 Error: fail on MAIL FROM", smtpCodeError)
		return
	}
	if strings.Contains(data, "SMTPUTF8") && s.config.FailOnSMTPUTF8 {
		s.writeLinef("%d 5.3.3 Command not implemented", smtpCodeNotImplemented)
		return
	}
	from := strings.TrimPrefix(data, "MAIL FROM:")
	from = strings.ReplaceAll(from, "BODY=8BITMIME", "")
	from = strings.ReplaceAll(from, "SMTPUTF8", "")
	if s.config.SupportDSN {
		from = strings.ReplaceAll(from, "RET=FULL", "")
	}
	from = strings.TrimSpace(from)
	if !strings.HasPrefix(from, "<valid-from") || !strings.HasSuffix(from, "@domain.tld>") {
		s.writeLinef("%d 5.1.2 Invalid from: %s", smtpCodeBadCmd, from)
		return
	}
	s.writeOK()
}

// handleRcptTo handles the RCPT TO command.
func (s *session) handleRcptTo(data string) {
	if s.config.FailOnRcptTo {
		s.writeLinef("%d 5.5.2 Error: fail on RCPT TO", smtpCodeError)
		return
	}
	to := strings.TrimPrefix(data, "RCPT TO:")
	if s.config.SupportDSN {
		to = strings.ReplaceAll(to, "NOTIFY=FAILURE,SUCCESS", "")
	}
	to = strings.TrimSpace(to)
	if !strings.EqualFold(to, "<valid-to@domain.tld>") {
		s.writeLinef("%d 5.1.2 Invalid to: %s", smtpCodeError, to)
		return
	}
	s.writeOK()
}

// handleAuth handles the AUTH command.
func (s *session) handleAuth(data string) {
	if s.config.FailOnAuth {
		s.writeLinef("%d 5.7.8 Error: authentication failed", smtpCodeAuthFailed)
		return
	}
	if s.config.TestSCRAM || strings.HasPrefix(data, "AUTH SCRAM-") {
		s.handleSCRAM(data)
		return
	}
	if s.config.TestNTLMv2 {
		parts := strings.Split(data, " ")
		if len(parts) != 3 {
			s.writeLinef("%d Authentication failed", smtpCodeAuthFailed)
			return
		}
		if parts[1] != "NTLM" {
			s.writeLinef("%d Unrecognized authentication mechanism", smtpCodeUnknownAuth)
			return
		}
		ntlmv2 := &testNTLMv2SMTP{
			username: "toni.tester",
			password: "Passw0rd!",
			domain:   "EXCHANGE",
		}
		ntlmv2.handleNTLMAuth(parts[2], s.reader, s.writer)
		return
	}
	s.writeLinef("%d 2.7.0 Authentication successful", smtpCodeAuthSuccess)
}

// handleSCRAM performs a SCRAM exchange for an AUTH command. The hash function
// and channel binding follow the mechanism unless the Config sets them.
func (s *session) handleSCRAM(data string) {
	parts := strings.Split(data, " ")
	if len(parts) < 2 {
		s.writeLinef("%d Unrecognized authentication mechanism", smtpCodeUnknownAuth)
		return
	}
	hashFunc, ok := scramHashFuncs[parts[1]]
	if !ok {
		s.writeLinef("%d Unrecognized authentication mechanism", smtpCodeUnknownAuth)
		return
	}
	if s.config.HashFunc != nil {
		hashFunc = s.config.HashFunc
	}
	scram := &testSCRAMSMTP{
		tlsServer:        s.config.IsSCRAMPlus || strings.HasSuffix(parts[1], "-PLUS"),
		h:                hashFunc,
		omitSignature:    s.config.SCRAMOmitServerSignature,
		earlySignature:   s.config.SCRAMEarlyServerSignature,
		invalidSignature: s.config.SCRAMInvalidServerSignature,
		iterations:       s.config.SCRAMIterations,
	}
	s.writeLinef("%d ", smtpCodeServerChallenge)
	scram.handleSCRAMAuth(s.reader, s.writer)
}

// handleData handles the DATA command.
func (s *session) handleData() bool {
	if s.config.FailOnDataInit {
		s.writeLinef("%d 5.5.1 Error: fail on DATA init", smtpCodeBadCmd)
		return true
	}
	s.writeLinef("%d End data with <CR><LF>.<CR><LF>", smtpCodeStartData)
	for {
		data, err := s.reader.ReadString('\n')
		if err != nil {
			s.server.t.Logf("testserver: failed to read data from connection: %s", err)
			if isClientClose(err) {
				s.notifyClientClosed()
			}
			return false
		}
		s.echof("%s", data)
		if strings.TrimSpace(data) != "." {
			continue
		}
		switch {
		case s.config.FailOnDataClose:
			s.writeLinef("%d 5.0.0 Error during DATA transmission", smtpCodeError)
		case s.config.FailTemp:
			s.writeLinef("%d 4.3.0 Error: fail on DATA close", smtpCodeActionAborted)
		default:
			s.writeLinef("%d 2.0.0 Ok: queued as 1234567890", smtpCodeOkay)
		}
		return true
	}
}

// handleVrfy handles the VRFY command.
func (s *session) handleVrfy(data string) {
	if s.config.VRFYUserUnknown {
		s.writeLinef("%d 5.1.1 User unknown", smtpCodeActionNotTaken)
		return
	}
	parts := strings.SplitN(data, " ", 2)
	if len(parts) != 2 {
		s.writeLinef("%d 5.0.0 Error: invalid syntax for VRFY", smtpCodeError)
		return
	}
	s.writeLinef("%d 2.0.0 Ok: %s OK", smtpCodeOkay, parts[1])
}

// handleQuit handles the QUIT command.
func (s *session) handleQuit() bool {
	if s.config.FailOnQuit {
		s.writeLinef("%d 5.1.2 Error: quit failed", smtpCodeError)
		return true
	}
	if s.config.SimulateShortResponse {
		_, _ = s.writer.Write([]byte("\x00\x00\x00\x1a\x00\x00\x00\x0a\x00\x00\x00\x00\x00\x00\x00\x00"))
		_, _ = s.writer.WriteString("221 Bye.\r\n")
		_ = s.writer.Flush()
		return true
	}
	s.writeLinef("%d 2.0.0 Bye", smtpCodeGoodbye)
	return false
}

// handleStartTLS handles the STARTTLS command and upgrades the connection to TLS.
func (s *session) handleStartTLS() bool {
	if s.config.FailOnSTARTTLS {
		s.writeLinef("%d 5.1.2 Error: starttls failed", smtpCodeError)
		return true
	}
	s.writeLinef("%d Ready to start TLS", smtpCodeReady)

	plainConn := s.conn
	tlsConn := tls.Server(plainConn, s.server.tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		if _, err = io.Copy(io.Discard, plainConn); err == nil || isClientClose(err) {
			s.notifyClientClosed()
		}
		return false
	}
	s.conn = tlsConn
	s.reader = bufio.NewReader(tlsConn)
	s.writer = bufio.NewWriter(tlsConn)
	return true
}

// writeLinef writes a formatted line terminated by CRLF to the client and to
// the echo buffer.
func (s *session) writeLinef(format string, values ...any) {
	// s.writeLine(fmt.Sprintf(format, values...))
	if _, err := fmt.Fprintf(s.writer, format+"\r\n", values...); err != nil {
		s.server.t.Logf("testserver: failed to write line: %s", err)
	}
	s.echof(format+"\r\n", values...)
	_ = s.writer.Flush()
}

// writeOK writes the default success response to the client.
func (s *session) writeOK() {
	s.writeLinef("%d 2.0.0 OK", smtpCodeOkay)
}

// echo writes data to the echo buffer, if configured.
func (s *session) echof(format string, values ...any) {
	if s.config.EchoBuffer == nil {
		return
	}
	s.config.BufferMutex.Lock()
	defer s.config.BufferMutex.Unlock()
	if _, err := fmt.Fprintf(s.config.EchoBuffer, format, values...); err != nil {
		s.server.t.Errorf("testserver: failed write to echo buffer: %s", err)
	}
}

// notifyClientClosed signals on the ClientClosed channel, if configured, without blocking.
func (s *session) notifyClientClosed() {
	if s.config.ClientClosed == nil {
		return
	}
	select {
	case s.config.ClientClosed <- struct{}{}:
	default:
	}
}
