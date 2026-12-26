// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package testserver

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
	"golang.org/x/text/encoding/unicode"

	"github.com/wneessen/go-mail/internal/ntlm"
)

// scramHashFuncs maps the SCRAM mechanisms the test server supports to their hash functions.
var scramHashFuncs = map[string]func() hash.Hash{
	"SCRAM-SHA-1":        sha1.New,
	"SCRAM-SHA-1-PLUS":   sha1.New,
	"SCRAM-SHA-256":      sha256.New,
	"SCRAM-SHA-256-PLUS": sha256.New,
}

// testSCRAMSMTP represents a part of the test server for SCRAM-based SMTP authentication.
// It does not do any actual verification of the client proof but verifies that the expected
// fields are present. We have actual real authentication tests for all SCRAM modes in the
// go-mail client_test.go
type testSCRAMSMTP struct {
	nonce            string
	h                func() hash.Hash
	tlsServer        bool
	omitSignature    bool
	earlySignature   bool
	invalidSignature bool
	iterations       int
}

// handleSCRAMAuth performs the SCRAM exchange on the session's buffered reader and writer. The
// SCRAM exchange is not mirrored to the echo buffer.
func (s *testSCRAMSMTP) handleSCRAMAuth(reader *bufio.Reader, writer *bufio.Writer) {
	writeLinef := func(format string, values ...any) error {
		_, err := fmt.Fprintf(writer, format+"\r\n", values...)
		if err != nil {
			return fmt.Errorf("unable to write line: %w", err)
		}
		return writer.Flush()
	}
	var authMsg string

	data, err := reader.ReadString('\n')
	if err != nil {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}
	data = strings.TrimSpace(data)
	decodedMessage, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}
	splits := strings.Split(string(decodedMessage), ",")
	if len(splits) != 4 {
		_ = writeLinef("%d Authentication failed: expected 4 parts", smtpCodeAuthFailed)
		return
	}
	if !s.tlsServer && splits[0] != "n" {
		_ = writeLinef("%d Authentication failed: expected n to be in the first part", smtpCodeAuthFailed)
		return
	}
	if s.tlsServer && !strings.HasPrefix(splits[0], "p=") {
		_ = writeLinef("%d Authentication failed: expected p= to be in the first part", smtpCodeAuthFailed)
		return
	}
	if splits[2] != "n=username" {
		_ = writeLinef("%d Authentication failed: expected n=username to be in the third part", smtpCodeAuthFailed)
		return
	}
	if !strings.HasPrefix(splits[3], "r=") {
		_ = writeLinef("%d Authentication failed: expected r= to be in the fourth part", smtpCodeAuthFailed)
		return
	}
	authMsg = splits[2] + "," + splits[3]

	clientNonce := s.extractNonce(string(decodedMessage))
	if clientNonce == "" {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}

	if s.earlySignature {
		s.sendServerSignature(reader, writeLinef, s.serverSignature(nil, ""))
		return
	}

	iters := 4096 // Default iterations count
	if s.iterations > 0 {
		iters = s.iterations
	}

	s.nonce = clientNonce + "server_nonce"
	serverFirstMessage := fmt.Sprintf("r=%s,s=%s,i=%d", s.nonce,
		base64.StdEncoding.EncodeToString([]byte("salt")), iters)
	_ = writeLinef("%d %s", smtpCodeServerChallenge,
		base64.StdEncoding.EncodeToString([]byte(serverFirstMessage)))
	authMsg = authMsg + "," + serverFirstMessage

	data, err = reader.ReadString('\n')
	if err != nil {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}
	data = strings.TrimSpace(data)
	decodedFinalMessage, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}
	splits = strings.Split(string(decodedFinalMessage), ",")

	if !s.tlsServer && splits[0] != "c=biws" {
		_ = writeLinef("%d Authentication failed: expected c=biws to be in the first part", smtpCodeAuthFailed)
		return
	}
	if s.tlsServer {
		if !strings.HasPrefix(splits[0], "c=") {
			_ = writeLinef("%d Authentication failed: expected c= to be in the first part", smtpCodeAuthFailed)
			return
		}
		channelBind, err := base64.StdEncoding.DecodeString(splits[0][2:])
		if err != nil {
			_ = writeLinef("%d Authentication failed: base64 channel bind is not valid - %s",
				smtpCodeAuthFailed, err)
			return
		}
		if !strings.HasPrefix(string(channelBind), "p=") {
			_ = writeLinef("%d Authentication failed: expected channel binding to start with p=-", smtpCodeAuthFailed)
			return
		}
		cbType := string(channelBind[2:])
		if !strings.HasPrefix(cbType, "tls-unique") && !strings.HasPrefix(cbType, "tls-exporter") {
			_ = writeLinef("%d Authentication failed: expected channel binding type tls-unique or tls-exporter",
				smtpCodeAuthFailed)
			return
		}
	}

	if !strings.HasPrefix(splits[1], "r=") {
		_ = writeLinef("%d Authentication failed: expected r to be in the second part", smtpCodeAuthFailed)
		return
	}
	if !strings.Contains(splits[1], "server_nonce") {
		_ = writeLinef("%d Authentication failed: expected server_nonce to be in the second part", smtpCodeAuthFailed)
		return
	}
	if !strings.HasPrefix(splits[2], "p=") {
		_ = writeLinef("%d Authentication failed - expected p to be in the third part", smtpCodeAuthFailed)
		return
	}

	if s.omitSignature {
		_ = writeLinef("%d Authentication successful", smtpCodeAuthSuccess)
		return
	}

	authMsg = authMsg + "," + splits[0] + "," + splits[1]
	saltedPwd, err := pbkdf2.Key(s.h, "password", []byte("salt"), 4096, s.h().Size())
	if err != nil {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}
	ssig := s.serverSignature(saltedPwd, authMsg)
	if s.invalidSignature {
		ssig[0] ^= 0xff
	}
	s.sendServerSignature(reader, writeLinef, ssig)
}

// serverSignature computes the SCRAM ServerSignature for the given salted password and
// AuthMessage.
func (s *testSCRAMSMTP) serverSignature(saltedPwd []byte, authMsg string) []byte {
	mac := hmac.New(s.h, saltedPwd)
	mac.Write([]byte("Server Key"))
	skey := mac.Sum(nil)

	mac = hmac.New(s.h, skey)
	mac.Write([]byte(authMsg))
	return mac.Sum(nil)
}

// sendServerSignature sends the server-final message with the given signature, waits for the
// client's response and then reports a successful authentication.
func (s *testSCRAMSMTP) sendServerSignature(reader *bufio.Reader, writeLinef func(string, ...any) error,
	ssig []byte,
) {
	serverFinalMessage := fmt.Sprintf("v=%s", base64.StdEncoding.EncodeToString(ssig))
	_ = writeLinef("%d %s", smtpCodeServerChallenge, base64.StdEncoding.EncodeToString([]byte(serverFinalMessage)))

	if _, err := reader.ReadString('\n'); err != nil {
		_ = writeLinef("%d Authentication failed", smtpCodeAuthFailed)
		return
	}

	_ = writeLinef("%d Authentication successful", smtpCodeAuthSuccess)
}

func (s *testSCRAMSMTP) extractNonce(message string) string {
	parts := strings.SplitSeq(message, ",")
	for part := range parts {
		if strings.HasPrefix(part, "r=") {
			return part[2:]
		}
	}
	return ""
}

// testNTLMv2SMTP represents a part of the test server for NTLMv2-based SMTP authentication.
type testNTLMv2SMTP struct {
	username string
	password string
	domain   string
}

// handleNTLMAuth performs the NTLMv2 exchange on the session's buffered reader and writer, starting
// with the initial client response given in data.
func (s *testNTLMv2SMTP) handleNTLMAuth(data string, reader *bufio.Reader, writer *bufio.Writer) {
	const challenge = "V3ryS4f3"

	writeLinef := func(format string, values ...any) error {
		_, err := fmt.Fprintf(writer, format+"\r\n", values...)
		if err != nil {
			return fmt.Errorf("unable to write line: %w", err)
		}
		return writer.Flush()
	}

	data = strings.TrimSpace(data)
	decodedMessage, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLinef("%d Authentication failed (base64 decode failed)", smtpCodeAuthFailed)
		return
	}

	// Invalid auth message
	if len(decodedMessage) < 12 {
		_ = writeLinef("%d Authentication failed (short message)", smtpCodeAuthFailed)
		return
	}

	// Signature
	if !bytes.Equal(decodedMessage[:8], []byte("NTLMSSP\x00")) {
		_ = writeLinef("%d Authentication failed (invalid signature)", smtpCodeAuthFailed)
		return
	}

	// Message type
	if binary.LittleEndian.Uint32(decodedMessage[8:12]) != uint32(1) {
		_ = writeLinef("%d Authentication failed (invalid message type - expected 1)", smtpCodeAuthFailed)
		return
	}

	// Type 1 message negotiate flags
	flags := binary.LittleEndian.Uint32(decodedMessage[12:16])
	if flags != 0x20081207 {
		_ = writeLinef("%d Authentication failed (invalid flags)", smtpCodeAuthFailed)
		return
	}

	// Make sure the message holds domain/workstation fields
	if len(decodedMessage) < 32 {
		_ = writeLinef("%d Authentication failed (short message - no domain)", smtpCodeAuthFailed)
		return
	}

	// Domain name field and offset to payload (incl. bounds check)
	domainLen := binary.LittleEndian.Uint16(decodedMessage[16:18])
	domainOffset := binary.LittleEndian.Uint32(decodedMessage[20:24])
	if int(domainOffset)+int(domainLen) > len(decodedMessage) {
		_ = writeLinef("%d Authentication failed (domain bound check fails)", smtpCodeAuthFailed)
		return
	}
	domain := utf16LEToString(decodedMessage[domainOffset : domainOffset+uint32(domainLen)])

	// Workstation field and offset to payload (incl. bounds check)
	workstationLen := binary.LittleEndian.Uint16(decodedMessage[24:26])
	workstationOffset := binary.LittleEndian.Uint32(decodedMessage[28:32])
	if int(workstationOffset)+int(workstationLen) > len(decodedMessage) {
		_ = writeLinef("%d Authentication failed (workstation bound check fails)", smtpCodeAuthFailed)
		return
	}
	workstation := utf16LEToString(decodedMessage[workstationOffset : workstationOffset+uint32(workstationLen)])

	// Verify expected domain
	if domain != s.domain {
		_ = writeLinef("%d Authentication failed (invalid domain)", smtpCodeAuthFailed)
		return
	}
	if workstation != "" {
		_ = writeLinef("%d Authentication failed (invalid workstation)", smtpCodeAuthFailed)
		return
	}

	// Create and send a server challenge
	challengeMsgRaw, err := ntlm.CreateChallengeMessage(flags, []byte(challenge), "localhost", domain)
	if err != nil {
		_ = writeLinef("%d Authentication failed (%s)", smtpCodeAuthFailed, err)
		return
	}
	challengeMsg := base64.StdEncoding.EncodeToString(challengeMsgRaw)
	_ = writeLinef("%d %s", smtpCodeServerChallenge, challengeMsg)

	// Read client response
	data, err = reader.ReadString('\n')
	if err != nil {
		_ = writeLinef("%d Authentication failed (2nd read failed)", smtpCodeAuthFailed)
		return
	}
	data = strings.TrimSpace(data)
	decodedMessage, err = base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLinef("%d Authentication failed (2nd base64 decode failed)", smtpCodeAuthFailed)
		return
	}

	// Fixed-header bounds and signature checks
	if len(decodedMessage) < 64 {
		_ = writeLinef("%d Authentication failed (short auth message)", smtpCodeAuthFailed)
		return
	}
	if !bytes.Equal(decodedMessage[:8], []byte("NTLMSSP\x00")) {
		_ = writeLinef("%d Authentication failed (invalid auth message signature)", smtpCodeAuthFailed)
		return
	}
	if binary.LittleEndian.Uint32(decodedMessage[8:12]) != uint32(3) {
		_ = writeLinef("%d Authentication failed (invalid message type - expected 3)", smtpCodeAuthFailed)
		return
	}

	lmResp, err := ntlmSecurityBuffer(decodedMessage, 12)
	if err != nil {
		_ = writeLinef("%d Authentication failed (invalid security buffer: LM response buffer)", smtpCodeAuthFailed)
		return
	}
	ntResp, err := ntlmSecurityBuffer(decodedMessage, 20)
	if err != nil {
		_ = writeLinef("%d Authentication failed (invalid security buffer: NT response buffer)", smtpCodeAuthFailed)
		return
	}
	domainRaw, err := ntlmSecurityBuffer(decodedMessage, 28)
	if err != nil {
		_ = writeLinef("%d Authentication failed (invalid security buffer: raw domain buffer)", smtpCodeAuthFailed)
		return
	}
	userRaw, err := ntlmSecurityBuffer(decodedMessage, 36)
	if err != nil {
		_ = writeLinef("%d Authentication failed (invalid security buffer: raw user buffer)", smtpCodeAuthFailed)
		return
	}
	workStationRaw, err := ntlmSecurityBuffer(decodedMessage, 44)
	if err != nil {
		_ = writeLinef("%d Authentication failed (invalid security buffer: raw workstation buffer)", smtpCodeAuthFailed)
		return
	}

	// Expected flags and fields
	flags = binary.LittleEndian.Uint32(decodedMessage[60:64])
	if flags&uint32(0x00000001) == 0 {
		_ = writeLinef("%d Authentication failed (missing unicode flag)", smtpCodeAuthFailed)
		return
	}
	user := utf16LEToString(userRaw)
	domain = utf16LEToString(domainRaw)
	workstation = utf16LEToString(workStationRaw)
	if user != s.username {
		_ = writeLinef("%d Authentication failed (invalid username: %s)", smtpCodeAuthFailed, user)
		return
	}
	if domain != s.domain {
		_ = writeLinef("%d Authentication failed (invalid domain: %s)", smtpCodeAuthFailed, domain)
		return
	}
	if workstation != "" {
		_ = writeLinef("%d Authentication failed (invalid workstation: %s)", smtpCodeAuthFailed, workstation)
		return
	}
	if len(ntResp) < 16 {
		_ = writeLinef("%d Authentication failed (invalid NT response buffer length)", smtpCodeAuthFailed)
		return
	}
	if len(lmResp) < 24 {
		_ = writeLinef("%d Authentication failed (invalid LM response buffer length)", smtpCodeAuthFailed)
		return
	}

	// Password verification
	ntProofStr := ntResp[:16]
	blob := ntResp[16:]
	pwUTF16, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).
		NewEncoder().Bytes([]byte(s.password))
	if err != nil {
		_ = writeLinef("%d Authentication failed (failed to encode password)", smtpCodeAuthFailed)
		return
	}
	h := md4.New()
	h.Write(pwUTF16)
	ntlmHash := h.Sum(nil)
	idUTF16, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).
		NewEncoder().Bytes([]byte(strings.ToUpper(user) + domain))
	if err != nil {
		_ = writeLinef("%d Authentication failed (failed to encode user/domain)", smtpCodeAuthFailed)
		return
	}
	mac := hmac.New(md5.New, ntlmHash)
	mac.Write(idUTF16)
	ntlmv2Hash := mac.Sum(nil)
	mac = hmac.New(md5.New, ntlmv2Hash)
	mac.Write([]byte(challenge))
	mac.Write(blob)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, ntProofStr) {
		_ = writeLinef("%d Authentication failed (password mismatch)", smtpCodeAuthFailed)
		return
	}

	_ = writeLinef("%d Authentication successful", smtpCodeAuthSuccess)
}

// utf16LEToString decodes a UTF-16LE encoded byte slice into a string. It returns an empty
// string if b has an odd length.
func utf16LEToString(b []byte) string {
	if len(b)%2 != 0 {
		return ""
	}
	u16 := make([]uint16, len(b)/2)
	for i := range u16 {
		u16[i] = binary.LittleEndian.Uint16(b[i*2:])
	}
	return string(utf16.Decode(u16))
}

// ntlmSecurityBuffer reads a len/maxlen/offset descriptor at fieldOffset and
// returns the referenced bytes, with bounds checking.
func ntlmSecurityBuffer(msg []byte, fieldOffset int) ([]byte, error) {
	if fieldOffset+8 > len(msg) {
		return nil, errors.New("invalid payload")
	}
	length := int(binary.LittleEndian.Uint16(msg[fieldOffset : fieldOffset+2]))
	offset := int(binary.LittleEndian.Uint32(msg[fieldOffset+4 : fieldOffset+8]))
	if length == 0 {
		return nil, nil
	}
	if offset+length > len(msg) {
		return nil, errors.New("invalid payload")
	}
	return msg[offset : offset+length], nil
}
