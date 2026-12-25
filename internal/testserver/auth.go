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

// testSCRAMSMTP represents a part of the test server for SCRAM-based SMTP authentication.
// It does not do any actual verification of the client proof but verifies that the expected
// fields are present. We have actual real authentication tests for all SCRAM modes in the
// go-mail client_test.go
type testSCRAMSMTP struct {
	nonce     string
	h         func() hash.Hash
	tlsServer bool
}

// handleSCRAMAuth performs the SCRAM exchange on the session's buffered reader and writer. The
// SCRAM exchange is not mirrored to the echo buffer.
func (s *testSCRAMSMTP) handleSCRAMAuth(reader *bufio.Reader, writer *bufio.Writer) {
	writeLine := func(data string) error {
		_, err := writer.WriteString(data + "\r\n")
		if err != nil {
			return fmt.Errorf("unable to write line: %w", err)
		}
		return writer.Flush()
	}
	var authMsg string

	data, err := reader.ReadString('\n')
	if err != nil {
		_ = writeLine("535 Authentication failed")
		return
	}
	data = strings.TrimSpace(data)
	decodedMessage, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLine("535 Authentication failed")
		return
	}
	splits := strings.Split(string(decodedMessage), ",")
	if len(splits) != 4 {
		_ = writeLine("535 Authentication failed - expected 4 parts")
		return
	}
	if !s.tlsServer && splits[0] != "n" {
		_ = writeLine("535 Authentication failed - expected n to be in the first part")
		return
	}
	if s.tlsServer && !strings.HasPrefix(splits[0], "p=") {
		_ = writeLine("535 Authentication failed - expected p= to be in the first part")
		return
	}
	if splits[2] != "n=username" {
		_ = writeLine("535 Authentication failed - expected n=username to be in the third part")
		return
	}
	if !strings.HasPrefix(splits[3], "r=") {
		_ = writeLine("535 Authentication failed - expected r= to be in the fourth part")
		return
	}
	authMsg = splits[2] + "," + splits[3]

	clientNonce := s.extractNonce(string(decodedMessage))
	if clientNonce == "" {
		_ = writeLine("535 Authentication failed")
		return
	}

	s.nonce = clientNonce + "server_nonce"
	serverFirstMessage := fmt.Sprintf("r=%s,s=%s,i=4096", s.nonce,
		base64.StdEncoding.EncodeToString([]byte("salt")))
	_ = writeLine(fmt.Sprintf("334 %s", base64.StdEncoding.EncodeToString([]byte(serverFirstMessage))))
	authMsg = authMsg + "," + serverFirstMessage

	data, err = reader.ReadString('\n')
	if err != nil {
		_ = writeLine("535 Authentication failed")
		return
	}
	data = strings.TrimSpace(data)
	decodedFinalMessage, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLine("535 Authentication failed")
		return
	}
	splits = strings.Split(string(decodedFinalMessage), ",")

	if !s.tlsServer && splits[0] != "c=biws" {
		_ = writeLine("535 Authentication failed - expected c=biws to be in the first part")
		return
	}
	if s.tlsServer {
		if !strings.HasPrefix(splits[0], "c=") {
			_ = writeLine("535 Authentication failed - expected c= to be in the first part")
			return
		}
		channelBind, err := base64.StdEncoding.DecodeString(splits[0][2:])
		if err != nil {
			_ = writeLine("535 Authentication failed - base64 channel bind is not valid - " + err.Error())
			return
		}
		if !strings.HasPrefix(string(channelBind), "p=") {
			_ = writeLine("535 Authentication failed - expected channel binding to start with p=-")
			return
		}
		cbType := string(channelBind[2:])
		if !strings.HasPrefix(cbType, "tls-unique") && !strings.HasPrefix(cbType, "tls-exporter") {
			_ = writeLine("535 Authentication failed - expected channel binding type tls-unique or tls-exporter")
			return
		}
	}

	if !strings.HasPrefix(splits[1], "r=") {
		_ = writeLine("535 Authentication failed - expected r to be in the second part")
		return
	}
	if !strings.Contains(splits[1], "server_nonce") {
		_ = writeLine("535 Authentication failed - expected server_nonce to be in the second part")
		return
	}
	if !strings.HasPrefix(splits[2], "p=") {
		_ = writeLine("535 Authentication failed - expected p to be in the third part")
		return
	}

	authMsg = authMsg + "," + splits[0] + "," + splits[1]
	saltedPwd, err := pbkdf2.Key(s.h, "password", []byte("salt"), 4096, s.h().Size())
	if err != nil {
		_ = writeLine("535 Authentication failed")
		return
	}
	mac := hmac.New(s.h, saltedPwd)
	mac.Write([]byte("Server Key"))
	skey := mac.Sum(nil)
	mac.Reset()

	mac = hmac.New(s.h, skey)
	mac.Write([]byte(authMsg))
	ssig := mac.Sum(nil)
	mac.Reset()

	serverFinalMessage := fmt.Sprintf("v=%s", base64.StdEncoding.EncodeToString(ssig))
	_ = writeLine(fmt.Sprintf("334 %s", base64.StdEncoding.EncodeToString([]byte(serverFinalMessage))))

	_, err = reader.ReadString('\n')
	if err != nil {
		_ = writeLine("535 Authentication failed")
		return
	}

	_ = writeLine("235 Authentication successful")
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
// with the initial client response given in data. The NTLM exchange is not mirrored to the echo buffer.
func (s *testNTLMv2SMTP) handleNTLMAuth(data string, reader *bufio.Reader, writer *bufio.Writer) {
	const challenge = "V3ryS4f3"

	writeLine := func(data string) error {
		_, err := writer.WriteString(data + "\r\n")
		if err != nil {
			return fmt.Errorf("unable to write line: %w", err)
		}
		return writer.Flush()
	}

	data = strings.TrimSpace(data)
	decodedMessage, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLine("535 Authentication failed (base64 decode failed)")
		return
	}

	// Invalid auth message
	if len(decodedMessage) < 12 {
		_ = writeLine("535 Authentication failed (short message)")
		return
	}

	// Signature
	if !bytes.Equal(decodedMessage[:8], []byte("NTLMSSP\x00")) {
		_ = writeLine("535 Authentication failed (invalid signature)")
		return
	}

	// Message type
	if binary.LittleEndian.Uint32(decodedMessage[8:12]) != uint32(1) {
		_ = writeLine("535 Authentication failed (invalid message type - expected 1)")
		return
	}

	// Type 1 message negotiate flags
	flags := binary.LittleEndian.Uint32(decodedMessage[12:16])
	if flags != 0x20081207 {
		_ = writeLine("535 Authentication failed (invalid flags)")
		return
	}

	// Make sure the message holds domain/workstation fields
	if len(decodedMessage) < 32 {
		_ = writeLine("535 Authentication failed (short message - no domain)")
		return
	}

	// Domain name field and offset to payload (incl. bounds check)
	domainLen := binary.LittleEndian.Uint16(decodedMessage[16:18])
	domainOffset := binary.LittleEndian.Uint32(decodedMessage[20:24])
	if int(domainOffset)+int(domainLen) > len(decodedMessage) {
		_ = writeLine("535 Authentication failed (domain bound check fails)")
		return
	}
	domain := utf16LEToString(decodedMessage[domainOffset : domainOffset+uint32(domainLen)])

	// Workstation field and offset to payload (incl. bounds check)
	workstationLen := binary.LittleEndian.Uint16(decodedMessage[24:26])
	workstationOffset := binary.LittleEndian.Uint32(decodedMessage[28:32])
	if int(workstationOffset)+int(workstationLen) > len(decodedMessage) {
		_ = writeLine("535 Authentication failed (workstation bound check fails)")
		return
	}
	workstation := utf16LEToString(decodedMessage[workstationOffset : workstationOffset+uint32(workstationLen)])

	// Verify expected domain
	if domain != s.domain {
		_ = writeLine("535 Authentication failed (invalid domain)")
		return
	}
	if workstation != "" {
		_ = writeLine("535 Authentication failed (invalid workstation)")
		return
	}

	// Create and send a server challenge
	challengeMsgRaw, err := ntlm.CreateChallengeMessage(flags, []byte(challenge), "localhost", domain)
	if err != nil {
		_ = writeLine("535 Authentication failed (" + err.Error() + ")")
		return
	}
	challengeMsg := base64.StdEncoding.EncodeToString(challengeMsgRaw)
	_ = writeLine("334 " + challengeMsg)

	// Read client response
	data, err = reader.ReadString('\n')
	if err != nil {
		_ = writeLine("535 Authentication failed (2nd read failed)")
		return
	}
	data = strings.TrimSpace(data)
	decodedMessage, err = base64.StdEncoding.DecodeString(data)
	if err != nil {
		_ = writeLine("535 Authentication failed (2nd base64 decode failed)")
		return
	}

	// Fixed-header bounds and signature checks
	if len(decodedMessage) < 64 {
		_ = writeLine("535 Authentication failed (short auth message)")
		return
	}
	if !bytes.Equal(decodedMessage[:8], []byte("NTLMSSP\x00")) {
		_ = writeLine("535 Authentication failed (invalid auth message signature)")
		return
	}
	if binary.LittleEndian.Uint32(decodedMessage[8:12]) != uint32(3) {
		_ = writeLine("535 Authentication failed (invalid message type - expected 3)")
		return
	}

	lmResp, err := ntlmSecurityBuffer(decodedMessage, 12)
	if err != nil {
		_ = writeLine("535 Authentication failed (invalid security buffer: LM response buffer)")
		return
	}
	ntResp, err := ntlmSecurityBuffer(decodedMessage, 20)
	if err != nil {
		_ = writeLine("535 Authentication failed (invalid security buffer: NT response buffer)")
		return
	}
	domainRaw, err := ntlmSecurityBuffer(decodedMessage, 28)
	if err != nil {
		_ = writeLine("535 Authentication failed (invalid security buffer: raw domain buffer)")
		return
	}
	userRaw, err := ntlmSecurityBuffer(decodedMessage, 36)
	if err != nil {
		_ = writeLine("535 Authentication failed (invalid security buffer: raw user buffer)")
		return
	}
	workStationRaw, err := ntlmSecurityBuffer(decodedMessage, 44)
	if err != nil {
		_ = writeLine("535 Authentication failed (invalid security buffer: raw workstation buffer)")
		return
	}

	// Expected flags and fields
	flags = binary.LittleEndian.Uint32(decodedMessage[60:64])
	if flags&uint32(0x00000001) == 0 {
		_ = writeLine("535 Authentication failed (missing unicode flag)")
		return
	}
	user := utf16LEToString(userRaw)
	domain = utf16LEToString(domainRaw)
	workstation = utf16LEToString(workStationRaw)
	if user != s.username {
		_ = writeLine("535 Authentication failed (invalid username: " + user + ")")
		return
	}
	if domain != s.domain {
		_ = writeLine("535 Authentication failed (invalid domain: " + domain + ")")
		return
	}
	if workstation != "" {
		_ = writeLine("535 Authentication failed (invalid workstation: " + workstation + ")")
		return
	}
	if len(ntResp) < 16 {
		_ = writeLine("535 Authentication failed (invalid NT response buffer length)")
		return
	}
	if len(lmResp) < 24 {
		_ = writeLine("535 Authentication failed (invalid LM response buffer length)")
		return
	}

	// Password verification
	ntProofStr := ntResp[:16]
	blob := ntResp[16:]
	pwUTF16, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).
		NewEncoder().Bytes([]byte(s.password))
	if err != nil {
		_ = writeLine("535 Authentication failed (failed to encode password)")
		return
	}
	h := md4.New()
	h.Write(pwUTF16)
	ntlmHash := h.Sum(nil)
	idUTF16, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).
		NewEncoder().Bytes([]byte(strings.ToUpper(user) + domain))
	if err != nil {
		_ = writeLine("535 Authentication failed (failed to encode user/domain)")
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
		_ = writeLine("535 Authentication failed (password mismatch))")
		return
	}

	_ = writeLine("235 Authentication successful")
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
