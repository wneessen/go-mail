// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/wneessen/go-mail/internal/helper"
)

func TestMsgWriter_Write(t *testing.T) {
	t.Run("msgWriter writes to memory for all charsets", func(t *testing.T) {
		for _, tt := range charsetTests {
			t.Run(tt.name, func(t *testing.T) {
				buffer := bytes.NewBuffer(nil)
				msgwriter := &msgWriter{
					writer:  buffer,
					charset: tt.value,
					encoder: mime.QEncoding,
				}
				_, err := msgwriter.Write([]byte("test"))
				if err != nil {
					t.Errorf("msgWriter failed to write: %s", err)
				}
			})
		}
	})
	t.Run("msgWriter writes to memory for all encodings", func(t *testing.T) {
		for _, tt := range encodingTests {
			t.Run(tt.name, func(t *testing.T) {
				buffer := bytes.NewBuffer(nil)
				msgwriter := &msgWriter{
					writer:  buffer,
					charset: CharsetUTF8,
					encoder: getEncoder(tt.value),
				}
				_, err := msgwriter.Write([]byte("test"))
				if err != nil {
					t.Errorf("msgWriter failed to write: %s", err)
				}
			})
		}
	})
	t.Run("msgWriter should fail on write", func(t *testing.T) {
		msgwriter := &msgWriter{
			writer:  failReadWriteSeekCloser{},
			charset: CharsetUTF8,
			encoder: getEncoder(EncodingQP),
		}
		_, err := msgwriter.Write([]byte("test"))
		if err == nil {
			t.Fatalf("msgWriter was supposed to fail on write")
		}
	})
	t.Run("msgWriter should fail on previous error", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter := &msgWriter{
			writer:  buffer,
			charset: CharsetUTF8,
			encoder: getEncoder(EncodingQP),
		}
		_, err := msgwriter.Write([]byte("test"))
		if err != nil {
			t.Errorf("msgWriter failed to write: %s", err)
		}
		msgwriter.err = errors.New("intentionally failed")
		_, err = msgwriter.Write([]byte("test2"))
		if err == nil {
			t.Fatalf("msgWriter was supposed to fail on second write")
		}
	})
}

func TestMsgWriter_writeMsg(t *testing.T) {
	msgwriter := &msgWriter{
		charset: CharsetUTF8,
		encoder: getEncoder(EncodingQP),
	}
	t.Run("msgWriter writes a simple message", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		now := time.Now()
		msgwriter.writer = buffer
		message := testMessage(t)
		message.SetDateWithValue(now)
		message.SetMessageIDWithValue("message@id.com")
		message.SetBulk()
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}

		var incorrectFields []string
		if !strings.Contains(buffer.String(), "MIME-Version: 1.0\r\n") {
			incorrectFields = append(incorrectFields, "MIME-Version")
		}
		if !strings.Contains(buffer.String(), fmt.Sprintf("Date: %s\r\n", now.Format(time.RFC1123Z))) {
			incorrectFields = append(incorrectFields, "Date")
		}
		if !strings.Contains(buffer.String(), "Message-ID: <message@id.com>\r\n") {
			incorrectFields = append(incorrectFields, "Message-ID")
		}
		if !strings.Contains(buffer.String(), "Precedence: bulk\r\n") {
			incorrectFields = append(incorrectFields, "Precedence")
		}
		if !strings.Contains(buffer.String(), "X-Auto-Response-Suppress: All\r\n") {
			incorrectFields = append(incorrectFields, "X-Auto-Response-Suppress")
		}
		if !strings.Contains(buffer.String(), "Subject: Testmail\r\n") {
			incorrectFields = append(incorrectFields, "Subject")
		}
		if !strings.Contains(buffer.String(), "User-Agent: go-mail v") {
			incorrectFields = append(incorrectFields, "User-Agent")
		}
		if !strings.Contains(buffer.String(), "X-Mailer: go-mail v") {
			incorrectFields = append(incorrectFields, "X-Mailer")
		}
		if !strings.Contains(buffer.String(), `From: <`+TestSenderValid+`>`) {
			incorrectFields = append(incorrectFields, "From")
		}
		if !strings.Contains(buffer.String(), `To: <`+TestRcptValid+`>`) {
			incorrectFields = append(incorrectFields, "From")
		}
		if !strings.Contains(buffer.String(), "Content-Type: text/plain; charset=UTF-8\r\n") {
			incorrectFields = append(incorrectFields, "Content-Type")
		}
		if !strings.Contains(buffer.String(), "Content-Transfer-Encoding: quoted-printable\r\n") {
			incorrectFields = append(incorrectFields, "Content-Transfer-Encoding")
		}
		if !strings.HasSuffix(buffer.String(), "\r\n\r\nTestmail") {
			incorrectFields = append(incorrectFields, "Message body")
		}
		if len(incorrectFields) > 0 {
			t.Fatalf("msgWriter failed to write correct fields: %s - mail: %s",
				strings.Join(incorrectFields, ", "), buffer.String())
		}
	})
	t.Run("msgWriter with no from address uses envelope from", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := NewMsg()
		if message == nil {
			t.Fatal("failed to create new message")
		}
		if err := message.EnvelopeFrom(TestSenderValid); err != nil {
			t.Errorf("failed to set sender address: %s", err)
		}
		if err := message.To(TestRcptValid); err != nil {
			t.Errorf("failed to set recipient address: %s", err)
		}
		message.Subject("Testmail")
		message.SetBodyString(TypeTextPlain, "Testmail")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "From: <"+TestSenderValid+">") {
			t.Errorf("expected envelope from address as from address, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter with no from address or envelope from", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := NewMsg()
		if message == nil {
			t.Fatal("failed to create new message")
		}
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if strings.Contains(buffer.String(), "From:") {
			t.Errorf("expected no from address, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter writes a multipart/mixed message", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithBoundary("testboundary"))
		message.AttachFile("testdata/attachment.txt")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "Content-Type: multipart/mixed") {
			t.Errorf("expected multipart/mixed, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary\r\n") {
			t.Errorf("expected boundary, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary--") {
			t.Errorf("expected end boundary, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter writes a multipart/related message", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithBoundary("testboundary"))
		message.EmbedFile("testdata/embed.txt")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "Content-Type: multipart/related") {
			t.Errorf("expected multipart/related, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary\r\n") {
			t.Errorf("expected boundary, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary--") {
			t.Errorf("expected end boundary, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter writes a multipart/alternative message", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithBoundary("testboundary"))
		message.AddAlternativeString(TypeTextHTML, "<html><body><h1>Testmail</h1></body></html>")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "Content-Type: multipart/alternative") {
			t.Errorf("expected multipart/alternative, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary\r\n") {
			t.Errorf("expected boundary, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary--") {
			t.Errorf("expected end boundary, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter quotes the boundary parameter only if needed", func(t *testing.T) {
		tests := []struct {
			boundary string
			param    string
		}{
			{"testboundary", "testboundary"},
			{"test'+_-.boundary", "test'+_-.boundary"},
			{"----=_NextPart_000_0012", `"----=_NextPart_000_0012"`},
			{"test:boundary", `"test:boundary"`},
			{"test boundary", `"test boundary"`},
		}
		for _, tt := range tests {
			t.Run(tt.boundary, func(t *testing.T) {
				buffer := bytes.NewBuffer(nil)
				msgwriter.writer = buffer
				message := testMessage(t, WithBoundary(tt.boundary))
				message.AttachFile("testdata/attachment.txt")
				msgwriter.writeMsg(message)
				if msgwriter.err != nil {
					t.Fatalf("msgWriter failed to write: %s", msgwriter.err)
				}
				want := "Content-Type: multipart/mixed;\r\n boundary=" + tt.param + "\r\n"
				if !strings.Contains(buffer.String(), want) {
					t.Errorf("expected header %q, got: %s", want, buffer.String())
				}
				if !strings.Contains(buffer.String(), "\r\n--"+tt.boundary+"\r\n") {
					t.Errorf("expected boundary %q without quotes in the body, got: %s", tt.boundary, buffer.String())
				}
			})
		}
	})
	t.Run("msgWriter writes a application/pgp-encrypted message", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithPGPType(PGPEncrypt), WithBoundary("testboundary"))
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "Content-Type: multipart/encrypted") {
			t.Errorf("expected multipart/encrypted, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary\r\n") {
			t.Errorf("expected boundary, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter writes a application/pgp-signature message", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithPGPType(PGPSignature), WithBoundary("testboundary"))
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "Content-Type: multipart/signed") {
			t.Errorf("expected multipart/signed, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "--testboundary\r\n") {
			t.Errorf("expected boundary, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter should ignore NoPGP", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithBoundary("testboundary"))
		message.pgptype = 9
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "--testboundary\r\n") {
			t.Errorf("expected boundary, got: %s", buffer.String())
		}
	})
	t.Run("msgWriter fails on S/MIME signing with broken rand.Reader", func(t *testing.T) {
		version, err := helper.GetGoVersion(false)
		if err != nil {
			t.Errorf("failed to get Go version: %s", err)
		}
		if version >= 1.24 {
			t.Skip("Go 1.24+ never fails on broken rand Reader. See: https://github.com/golang/go/issues/66821")
		}
		defaultRandReader := rand.Reader
		t.Cleanup(func() { rand.Reader = defaultRandReader })
		rand.Reader = &randReader{failon: 1}
		keypair, err := getDummyKeyPairTLS()
		if err != nil {
			t.Fatalf("failed to get dummy key material: %s", err)
		}

		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		if err = message.SignWithTLSCertificate(keypair); err != nil {
			t.Fatalf("failed to initialize S/MIME signing: %s", err)
		}
		msgwriter.writeMsg(message)
		if msgwriter.err == nil {
			t.Errorf("msgWriter should have failed to write with broken rand.Reader")
		}
		expErr := "failed to read from rand.Reader: broken reader"
		if !strings.EqualFold(msgwriter.err.Error(), expErr) {
			t.Errorf("expected msgWriter to fail with: %s, got: %s", expErr, msgwriter.err)
		}
	})
}

func TestMsgWriter_writeMsg_headerCountWithEmptyHeaders(t *testing.T) {
	render := func(t *testing.T, msg *Msg) (string, int) {
		t.Helper()
		buffer := bytes.NewBuffer(nil)
		mw := &msgWriter{writer: buffer, charset: CharsetUTF8, encoder: getEncoder(EncodingQP)}
		mw.writeMsg(msg)
		if mw.err != nil {
			t.Fatalf("msgwriter failed to write: %s", mw.err)
		}
		return buffer.String(), msg.headerCount
	}
	skipLines := func(t *testing.T, rendered string, count int) string {
		t.Helper()
		for range count {
			idx := strings.Index(rendered, SingleNewLine)
			if idx == -1 {
				t.Fatalf("rendered message has less than %d lines", count)
			}
			rendered = rendered[idx+len(SingleNewLine):]
		}
		return rendered
	}

	tests := []struct {
		name  string
		empty func(*Msg)
	}{
		{"empty generic header", func(m *Msg) { m.SetGenHeader("X-Empty-Header") }},
		{"empty address header", func(m *Msg) { m.CcIgnoreInvalid("invalid") }},
		{"multiple empty headers", func(m *Msg) {
			m.SetGenHeader("X-Empty-Header")
			m.SetGenHeader("X-Another-Empty-Header")
			m.CcIgnoreInvalid("invalid")
			m.ReplyToMailAddress()
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseline, baselineCount := render(t, testMessage(t))

			message := testMessage(t)
			tt.empty(message)
			rendered, count := render(t, message)

			if strings.Contains(rendered, "Empty-Header:") || strings.Contains(rendered, "Cc:") ||
				strings.Contains(rendered, "Reply-To:") {
				t.Errorf("empty headers are expected to be omitted, got: %s", rendered)
			}
			if count != baselineCount {
				t.Errorf("empty headers changed the header count, expected: %d, got: %d", baselineCount, count)
			}
			want := skipLines(t, baseline, baselineCount)
			got := skipLines(t, rendered, count)
			if got != want {
				t.Errorf("content after counted header lines does not match\nexpected: %q\ngot:      %q", want, got)
			}
		})
	}
}

func TestMsgWriter_writePreformattedGenHeader(t *testing.T) {
	t.Run("message with no preformatted headerset", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter := &msgWriter{
			writer:  buffer,
			charset: CharsetUTF8,
			encoder: getEncoder(EncodingQP),
		}
		message := testMessage(t)
		message.SetGenHeaderPreformatted(HeaderContentID, "This is a content id")
		message.AddGenHeaderPreformatted(HeaderContentID, "This is another content id")
		msgwriter.writeMsg(message)
		if !strings.Contains(buffer.String(), "Content-ID: This is a content id\r\n") {
			t.Errorf("expected preformatted header, got: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "Content-ID: This is another content id\r\n") {
			t.Errorf("expected additional preformatted header, got: %s", buffer.String())
		}
	})
	t.Run("preformatted single-instance header takes precedence over other values", func(t *testing.T) {
		tests := []struct {
			name   string
			header Header
			value  string
			setup  func(*testing.T, *Msg)
		}{
			{"Subject set via Subject", HeaderSubject, "Preformatted subject", nil},
			{"lower-case subject", Header("subject"), "Preformatted subject", nil},
			{"default Date", HeaderDate, "Mon, 01 Jan 2024 00:00:00 +0000", nil},
			{"default Message-ID", HeaderMessageID, "<preformatted@example.com>", nil},
			{"default MIME-Version", HeaderMIMEVersion, "1.0", nil},
			{"From address header", Header(HeaderFrom), "<preformatted@example.com>", nil},
			{"To address header", Header(HeaderTo), "<preformatted@example.com>", nil},
			{
				"Cc address header", Header(HeaderCc), "<preformatted@example.com>",
				func(t *testing.T, message *Msg) {
					if err := message.Cc(TestRcptValid); err != nil {
						t.Fatalf("failed to set Cc address: %s", err)
					}
				},
			},
			{
				"Reply-To address header", Header(HeaderReplyTo), "<preformatted@example.com>",
				func(t *testing.T, message *Msg) {
					if err := message.ReplyTo(TestRcptValid); err != nil {
						t.Fatalf("failed to set Reply-To address: %s", err)
					}
				},
			},
			{
				"In-Reply-To set via SetGenHeader", HeaderInReplyTo, "<preformatted@example.com>",
				func(_ *testing.T, message *Msg) {
					message.SetGenHeader(HeaderInReplyTo, "<generic@example.com>")
				},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				buffer := bytes.NewBuffer(nil)
				msgwriter := &msgWriter{
					writer:  buffer,
					charset: CharsetUTF8,
					encoder: getEncoder(EncodingQP),
				}
				message := testMessage(t)
				if tt.setup != nil {
					tt.setup(t, message)
				}
				message.SetGenHeaderPreformatted(tt.header, tt.value)
				msgwriter.writeMsg(message)

				lines := headerLines(buffer.String(), string(tt.header))
				if len(lines) != 1 {
					t.Fatalf("expected exactly one %s header, got %d: %v", tt.header, len(lines), lines)
				}
				want := fmt.Sprintf("%s: %s", tt.header, tt.value)
				if lines[0] != want {
					t.Errorf("expected preformatted header %q, got: %q", want, lines[0])
				}
			})
		}
	})
	t.Run("repeatable header is written from both generic and preformatted values", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter := &msgWriter{
			writer:  buffer,
			charset: CharsetUTF8,
			encoder: getEncoder(EncodingQP),
		}
		message := testMessage(t)
		message.SetGenHeader("Comments", "generic")
		message.AddGenHeaderPreformatted("Comments", "preformatted")
		msgwriter.writeMsg(message)

		lines := headerLines(buffer.String(), "Comments")
		if len(lines) != 2 {
			t.Errorf("expected two Comments headers, got %d: %v", len(lines), lines)
		}
	})
	t.Run("preformatted Subject set with different case is written once", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter := &msgWriter{
			writer:  buffer,
			charset: CharsetUTF8,
			encoder: getEncoder(EncodingQP),
		}
		message := testMessage(t)
		message.SetGenHeaderPreformatted(HeaderSubject, "first")
		message.AddGenHeaderPreformatted("subject", "second")
		msgwriter.writeMsg(message)

		lines := headerLines(buffer.String(), string(HeaderSubject))
		if len(lines) != 1 {
			t.Fatalf("expected exactly one Subject header, got %d: %v", len(lines), lines)
		}
		if lines[0] != "subject: second" {
			t.Errorf("expected the last preformatted Subject to be written, got: %q", lines[0])
		}
	})
}

// headerLines returns all lines of the message header section that belong to the given header field.
// The header field name is compared case-insensitively.
func headerLines(message, header string) []string {
	section, _, _ := strings.Cut(message, DoubleNewLine)
	prefix := strings.ToLower(header) + ":"
	var lines []string
	for line := range strings.SplitSeq(section, SingleNewLine) {
		if strings.HasPrefix(strings.ToLower(line), prefix) {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestMsgWriter_addFiles(t *testing.T) {
	msgwriter := &msgWriter{
		charset: CharsetUTF8,
		encoder: getEncoder(EncodingQP),
	}
	tests := []struct {
		name     string
		filename string
		expect   string
		// extended marks a non-ASCII filename that must be emitted as an RFC 2231
		// extended parameter (key*=charset''pct) rather than a quoted-string. In that
		// case expect holds the charset''pct value.
		extended bool
	}{
		{"normal US-ASCII filename", "test.txt", "test.txt", false},
		{"normal US-ASCII filename with space", "test file.txt", "test file.txt", false},
		{"filename with new lines", "test\r\n.txt", "test__.txt", false},
		{"filename with disallowed character:\x22", "test\x22.txt", "test_.txt", false},
		{"filename with disallowed character:\x2f", "test\x2f.txt", "test_.txt", false},
		{"filename with disallowed character:\x3a", "test\x3a.txt", "test_.txt", false},
		{"filename with disallowed character:\x3c", "test\x3c.txt", "test_.txt", false},
		{"filename with disallowed character:\x3e", "test\x3e.txt", "test_.txt", false},
		{"filename with disallowed character:\x3f", "test\x3f.txt", "test_.txt", false},
		{"filename with disallowed character:\x5c", "test\x5c.txt", "test_.txt", false},
		{"filename with disallowed character:\x7c", "test\x7c.txt", "test_.txt", false},
		{"filename with disallowed character:\x7f", "test\x7f.txt", "test_.txt", false},
		{
			"japanese characters filename", "添付ファイル.txt",
			"utf-8''%E6%B7%BB%E4%BB%98%E3%83%95%E3%82%A1%E3%82%A4%E3%83%AB.txt", true,
		},
		{
			"simplified chinese characters filename", "测试附件文件.txt",
			"utf-8''%E6%B5%8B%E8%AF%95%E9%99%84%E4%BB%B6%E6%96%87%E4%BB%B6.txt", true,
		},
		{
			"cyrillic characters filename", "Тестовый прикрепленный файл.txt",
			"utf-8''%D0%A2%D0%B5%D1%81%D1%82%D0%BE%D0%B2%D1%8B%D0%B9%20%D0%BF%D1%80" +
				"%D0%B8%D0%BA%D1%80%D0%B5%D0%BF%D0%BB%D0%B5%D0%BD%D0%BD%D1%8B%D0%B9%20" +
				"%D1%84%D0%B0%D0%B9%D0%BB.txt", true,
		},
	}
	for _, tt := range tests {
		t.Run("addFile with filename sanitization: "+tt.name, func(t *testing.T) {
			buffer := bytes.NewBuffer(nil)
			msgwriter.writer = buffer
			message := testMessage(t)
			message.AttachFile("testdata/attachment.txt", WithFileName(tt.filename))
			msgwriter.writeMsg(message)
			if msgwriter.err != nil {
				t.Errorf("msgWriter failed to write: %s", msgwriter.err)
			}

			var ctExpect, cdExpect, ctName, cdFilename string
			if tt.extended {
				cdFilename = fmt.Sprintf(`filename*=%s`, tt.expect)
				ctName = fmt.Sprintf(`name*=%s`, tt.expect)
			} else {
				cdFilename = fmt.Sprintf(`filename="%s"`, tt.expect)
				ctName = fmt.Sprintf(`name="%s"`, tt.expect)
			}
			cdExpect = fmt.Sprintf(`Content-Disposition: attachment; %s`, cdFilename)
			ctExpect = fmt.Sprintf(`Content-Type: text/plain; charset=utf-8; %s`, ctName)

			if !strings.Contains(buffer.String(), ctExpect) {
				t.Errorf("expected content-type: %q, got: %q", ctExpect, buffer.String())
			}
			if !strings.Contains(buffer.String(), cdExpect) {
				t.Errorf("expected content-disposition: %q, got: %q", cdExpect, buffer.String())
			}
		})
	}
	t.Run("message with a single file attached", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.AttachFile("testdata/attachment.txt")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		switch runtime.GOOS {
		case "windows":
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudA0K") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		default:
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudAo=") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		}
		if !strings.Contains(buffer.String(), `Content-Disposition: attachment; filename="attachment.txt"`) {
			t.Errorf("Content-Disposition header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Type: text/plain; charset=utf-8; name="attachment.txt"`) {
			t.Errorf("Content-Type header not found for attachment. Mail: %s", buffer.String())
		}
	})
	t.Run("message with a single file attached no extension", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.AttachFile("testdata/attachment")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		switch runtime.GOOS {
		case "windows":
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudA0K") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		default:
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudAo=") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		}
		if !strings.Contains(buffer.String(), `Content-Disposition: attachment; filename="attachment"`) {
			t.Errorf("Content-Disposition header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Type: application/octet-stream; name="attachment"`) {
			t.Errorf("Content-Type header not found for attachment. Mail: %s", buffer.String())
		}
	})
	t.Run("message with a single file attached custom content-type", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.AttachFile("testdata/attachment.txt", WithFileContentType(TypeAppOctetStream))
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		switch runtime.GOOS {
		case "windows":
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudA0K") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		default:
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudAo=") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		}
		if !strings.Contains(buffer.String(), `Content-Disposition: attachment; filename="attachment.txt"`) {
			t.Errorf("Content-Disposition header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Type: application/octet-stream; name="attachment.txt"`) {
			t.Errorf("Content-Type header not found for attachment. Mail: %s", buffer.String())
		}
	})
	t.Run("message with a single file attached custom transfer-encoding", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.AttachFile("testdata/attachment.txt", WithFileEncoding(EncodingUSASCII))
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "\r\n\r\nThis is a test attachment") {
			t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Disposition: attachment; filename="attachment.txt"`) {
			t.Errorf("Content-Disposition header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Type: text/plain; charset=utf-8; name="attachment.txt"`) {
			t.Errorf("Content-Type header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Transfer-Encoding: 7bit`) {
			t.Errorf("Content-Transfer-Encoding header not found for attachment. Mail: %s", buffer.String())
		}
	})
	t.Run("re-rendering message preserves custom file transfer-encoding", func(t *testing.T) {
		tests := []struct {
			name     string
			encoding Encoding
		}{
			{"8bit", NoEncoding},
			{"7bit", EncodingUSASCII},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				const attachContent = "This is a test attachment\r\n"
				const embedContent = "This is a test embed\r\n"
				message := testMessage(t)
				if err := message.AttachReader("attachment.txt", strings.NewReader(attachContent),
					WithFileEncoding(tt.encoding)); err != nil {
					t.Fatalf("failed to attach reader: %s", err)
				}
				if err := message.EmbedReader("embed.txt", strings.NewReader(embedContent),
					WithFileEncoding(tt.encoding)); err != nil {
					t.Fatalf("failed to embed reader: %s", err)
				}

				var first, second bytes.Buffer
				if _, err := message.WriteTo(&first); err != nil {
					t.Fatalf("first WriteTo failed: %s", err)
				}
				if _, err := message.WriteTo(&second); err != nil {
					t.Fatalf("second WriteTo failed: %s", err)
				}
				if first.String() != second.String() {
					t.Errorf("re-rendering message changed output for %s file encoding:\nfirst:\n%s\nsecond:\n%s",
						tt.encoding, first.String(), second.String())
				}
				if !strings.Contains(second.String(), "\r\n\r\n"+attachContent) {
					t.Errorf("expected unencoded attachment content in second render, got:\n%s", second.String())
				}
				if !strings.Contains(second.String(), "\r\n\r\n"+embedContent) {
					t.Errorf("expected unencoded embed content in second render, got:\n%s", second.String())
				}
			})
		}
	})
	t.Run("message with pre-set Content-Transfer-Encoding file header", func(t *testing.T) {
		for _, headerVal := range []string{"8bit", " 8BIT "} {
			t.Run(headerVal, func(t *testing.T) {
				const content = "Raw unencoded attachment content\r\n"
				message := testMessage(t)
				if err := message.AttachReader("attachment.txt", strings.NewReader(content)); err != nil {
					t.Fatalf("failed to attach reader: %s", err)
				}
				message.GetAttachments()[0].Header.Set(HeaderContentTransferEnc.String(), headerVal)

				var buffer bytes.Buffer
				if _, err := message.WriteTo(&buffer); err != nil {
					t.Fatalf("WriteTo failed: %s", err)
				}
				if !strings.Contains(buffer.String(), "\r\n\r\n"+content) {
					t.Errorf("expected body to honor pre-set Content-Transfer-Encoding %q, got:\n%s",
						headerVal, buffer.String())
				}
			})
		}
	})
	t.Run("message with blank Content-Transfer-Encoding file header", func(t *testing.T) {
		message := testMessage(t)
		if err := message.AttachReader("attachment.txt", strings.NewReader("This is a test attachment\n")); err != nil {
			t.Fatalf("failed to attach reader: %s", err)
		}
		file := message.GetAttachments()[0]
		file.Header.Set(HeaderContentTransferEnc.String(), "   ")

		var buffer bytes.Buffer
		if _, err := message.WriteTo(&buffer); err != nil {
			t.Fatalf("WriteTo failed: %s", err)
		}
		if got := file.Header.Get(HeaderContentTransferEnc.String()); got != EncodingB64.String() {
			t.Errorf("expected blank Content-Transfer-Encoding header to be replaced with %q, got %q",
				EncodingB64, got)
		}
		if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudAo=") {
			t.Errorf("expected base64 encoded attachment content, got:\n%s", buffer.String())
		}
	})
	t.Run("S/MIME signed message preserves custom file transfer-encoding", func(t *testing.T) {
		const attachContent = "This is a signed 8bit attachment\r\n"
		const embedContent = "This is a signed 8bit embed\r\n"
		keypair, err := getDummyKeyPairTLS()
		if err != nil {
			t.Fatalf("failed to load dummy key material: %s", err)
		}
		message := testMessage(t)
		if err = message.AttachReader("attachment.txt", strings.NewReader(attachContent),
			WithFileEncoding(NoEncoding)); err != nil {
			t.Fatalf("failed to attach reader: %s", err)
		}
		if err = message.EmbedReader("embed.txt", strings.NewReader(embedContent),
			WithFileEncoding(NoEncoding)); err != nil {
			t.Fatalf("failed to embed reader: %s", err)
		}
		if err = message.SignWithTLSCertificate(keypair); err != nil {
			t.Fatalf("failed to initialize S/MIME signing: %s", err)
		}

		var buffer bytes.Buffer
		if _, err = message.WriteTo(&buffer); err != nil {
			t.Fatalf("WriteTo failed: %s", err)
		}
		if !strings.Contains(buffer.String(), "\r\n\r\n"+attachContent) {
			t.Errorf("expected 8bit attachment content in S/MIME signed message, got:\n%s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "\r\n\r\n"+embedContent) {
			t.Errorf("expected 8bit embed content in S/MIME signed message, got:\n%s", buffer.String())
		}
	})
	t.Run("message with a single file attached custom description", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.AttachFile("testdata/attachment.txt", WithFileDescription("Testdescription"))
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		switch runtime.GOOS {
		case "windows":
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudA0K") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		default:
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudAo=") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		}
		if !strings.Contains(buffer.String(), `Content-Disposition: attachment; filename="attachment.txt"`) {
			t.Errorf("Content-Disposition header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Type: text/plain; charset=utf-8; name="attachment.txt"`) {
			t.Errorf("Content-Type header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Transfer-Encoding: base64`) {
			t.Errorf("Content-Transfer-Encoding header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Description: Testdescription`) {
			t.Errorf("Content-Description header not found for attachment. Mail: %s", buffer.String())
		}
	})
	t.Run("message with attachment but no body part", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.parts = nil
		message.AttachFile("testdata/attachment.txt")
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		switch runtime.GOOS {
		case "windows":
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudA0K") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		default:
			if !strings.Contains(buffer.String(), "VGhpcyBpcyBhIHRlc3QgYXR0YWNobWVudAo=") {
				t.Errorf("attachment not found in mail message. Mail: %s", buffer.String())
			}
		}
		if !strings.Contains(buffer.String(), `Content-Disposition: attachment; filename="attachment.txt"`) {
			t.Errorf("Content-Disposition header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Type: text/plain; charset=utf-8; name="attachment.txt"`) {
			t.Errorf("Content-Type header not found for attachment. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), `Content-Transfer-Encoding: base64`) {
			t.Errorf("Content-Transfer-Encoding header not found for attachment. Mail: %s", buffer.String())
		}
	})
}

// TestMsgWriter_addFiles_rfc2231RoundTrip verifies that non-ASCII attachment and embed
// filenames are emitted so that a spec-conformant reader recovers the exact filename. It
// parses the generated message back with the standard library's mime.ParseMediaType and
// checks both the Content-Type name and the Content-Disposition filename for the attachment
// and the inline embed. RFC 2047 encoded-words in a parameter (the previous behaviour) do
// not round-trip here, so this covers the whole class of parameter seams at once.
func TestMsgWriter_addFiles_rfc2231RoundTrip(t *testing.T) {
	tests := []struct {
		name     string
		filename string
	}{
		{"short umlaut", "Größe.pdf"},
		{"cjk", "添付ファイル.txt"},
		{"long with spaces", "Übersicht Jänner Geschäftszahlen 2025 Faß und eine lange Bezeichnung.pdf"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			message := NewMsg()
			if err := message.From("from@example.com"); err != nil {
				t.Fatalf("failed to set From: %s", err)
			}
			if err := message.To("to@example.com"); err != nil {
				t.Fatalf("failed to set To: %s", err)
			}
			message.Subject("round-trip")
			message.SetBodyString(TypeTextPlain, "body")
			if err := message.AttachReader(tt.filename, bytes.NewReader([]byte("attachment"))); err != nil {
				t.Fatalf("failed to attach reader: %s", err)
			}
			if err := message.EmbedReader(tt.filename, bytes.NewReader([]byte("embed"))); err != nil {
				t.Fatalf("failed to embed reader: %s", err)
			}

			var buffer bytes.Buffer
			if _, err := message.WriteTo(&buffer); err != nil {
				t.Fatalf("failed to write message: %s", err)
			}

			parsed, err := mail.ReadMessage(bytes.NewReader(buffer.Bytes()))
			if err != nil {
				t.Fatalf("failed to parse written message: %s", err)
			}

			var attachmentSeen, embedSeen bool
			walkMIMEParts(t, parsed.Header.Get("Content-Type"), parsed.Body, func(header textproto.MIMEHeader) {
				disposition, cdParams, cderr := mime.ParseMediaType(header.Get("Content-Disposition"))
				if cderr != nil {
					return
				}
				filename, ok := cdParams["filename"]
				if !ok {
					return
				}
				if filename != tt.filename {
					t.Errorf("Content-Disposition filename round-trip failed, got: %q, want: %q",
						filename, tt.filename)
				}
				if _, ctParams, cterr := mime.ParseMediaType(header.Get("Content-Type")); cterr != nil {
					t.Errorf("failed to parse Content-Type: %s", cterr)
				} else if name := ctParams["name"]; name != tt.filename {
					t.Errorf("Content-Type name round-trip failed, got: %q, want: %q", name, tt.filename)
				}
				switch disposition {
				case "attachment":
					attachmentSeen = true
				case "inline":
					embedSeen = true
				}
			})
			if !attachmentSeen {
				t.Error("attachment part with a filename parameter was not found")
			}
			if !embedSeen {
				t.Error("inline embed part with a filename parameter was not found")
			}
		})
	}
}

// walkMIMEParts recursively descends a MIME message body, invoking visit with the header of
// every part (including parts nested inside multipart containers).
func walkMIMEParts(t *testing.T, contentType string, body io.Reader, visit func(textproto.MIMEHeader)) {
	t.Helper()
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || !strings.HasPrefix(mediaType, "multipart/") {
		return
	}
	reader := multipart.NewReader(body, params["boundary"])
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("failed to read MIME part: %s", err)
		}
		visit(part.Header)
		walkMIMEParts(t, part.Header.Get("Content-Type"), part, visit)
	}
}

func TestMsgWriter_writePart(t *testing.T) {
	msgwriter := &msgWriter{
		charset: CharsetUTF8,
		encoder: getEncoder(EncodingQP),
	}
	t.Run("message with no part charset should use default message charset", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t, WithCharset(CharsetUTF7))
		message.AddAlternativeString(TypeTextPlain, "thisisatest")
		message.parts[1].charset = ""
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "ontent-Type: text/plain; charset=UTF-7\r\n\r\nTestmail") {
			t.Errorf("part not found in mail message. Mail: %s", buffer.String())
		}
		if !strings.Contains(buffer.String(), "ontent-Type: text/plain; charset=UTF-7\r\n\r\nthisisatest") {
			t.Errorf("part not found in mail message. Mail: %s", buffer.String())
		}
	})
	t.Run("message with parts that have a description", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		message.AddAlternativeString(TypeTextPlain, "thisisatest")
		message.parts[1].description = "thisisadescription"
		msgwriter.writeMsg(message)
		if msgwriter.err != nil {
			t.Errorf("msgWriter failed to write: %s", msgwriter.err)
		}
		if !strings.Contains(buffer.String(), "Content-Description: thisisadescription") {
			t.Errorf("part description not found in mail message. Mail: %s", buffer.String())
		}
	})
}

func TestMsgWriter_writeString(t *testing.T) {
	msgwriter := &msgWriter{
		charset: CharsetUTF8,
		encoder: getEncoder(EncodingQP),
	}
	t.Run("writeString succeeds", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.writeString("thisisatest")
		if !strings.EqualFold(buffer.String(), "thisisatest") {
			t.Errorf("writeString failed, expected: thisisatest got: %s", buffer.String())
		}
	})
	t.Run("writeString fails", func(t *testing.T) {
		msgwriter.writer = failReadWriteSeekCloser{}
		msgwriter.writeString("thisisatest")
		if msgwriter.err == nil {
			t.Errorf("writeString succeeded, expected error")
		}
	})
	t.Run("writeString on errored writer should return", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.err = errors.New("intentional error")
		msgwriter.writeString("thisisatest")
		if !strings.EqualFold(buffer.String(), "") {
			t.Errorf("writeString succeeded, expected: empty string, got: %s", buffer.String())
		}
	})
}

func TestMsgWriter_writeHeader(t *testing.T) {
	msgwriter := &msgWriter{
		charset: CharsetUTF8,
		encoder: getEncoder(EncodingQP),
	}
	t.Run("writeHeader with single value", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.writeHeader(HeaderMessageID, "this.is.a.test")
		if !strings.EqualFold(buffer.String(), "Message-ID: this.is.a.test\r\n") {
			t.Errorf("writeHeader failed, expected: %s, got: %s", "Message-ID: this.is.a.test",
				buffer.String())
		}
	})
	t.Run("writeHeader with multiple values", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.writeHeader(HeaderMessageID, "this.is.a.test", "this.as.well")
		if !strings.EqualFold(buffer.String(), "Message-ID: this.is.a.test, this.as.well\r\n") {
			t.Errorf("writeHeader failed, expected: %s, got: %s", "Message-ID: this.is.a.test, this.as.well",
				buffer.String())
		}
	})
	t.Run("writeHeader with no values", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		lines := msgwriter.writeHeader(HeaderMessageID)
		// While technically it is permitted to have empty headers, it's recommend to omit them if
		// no value is present. We follow this recommendation.
		if !strings.EqualFold(buffer.String(), "") {
			t.Errorf("writeHeader failed, expected: %s, got: %s", "", buffer.String())
		}
		if lines != 0 {
			t.Errorf("writeHeader with no values reported %d written lines, want 0", lines)
		}
	})
	t.Run("writeHeader with very long value", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.writeHeader(HeaderMessageID, strings.Repeat("a", MaxHeaderLength-13), "next-row")
		want := "Message-ID:\r\n " + strings.Repeat("a", MaxHeaderLength-13) + ",\r\n next-row\r\n"
		if !strings.EqualFold(buffer.String(), want) {
			t.Errorf("writeHeader failed, expected: %s, got: %s", want, buffer.String())
		}
	})
	t.Run("writeHeader with word at the RFC 5322 line limit", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.err = nil
		lines := msgwriter.writeHeader(HeaderSubject, strings.Repeat("a", maxHeaderLineOctets-1))
		if msgwriter.err != nil {
			t.Errorf("writeHeader failed: %s", msgwriter.err)
		}
		want := "Subject:\r\n " + strings.Repeat("a", maxHeaderLineOctets-1) + "\r\n"
		if buffer.String() != want {
			t.Errorf("writeHeader failed, expected a folded %d octet line, got %d bytes",
				maxHeaderLineOctets, buffer.Len())
		}
		if lines != 2 {
			t.Errorf("writeHeader reported %d written lines, want 2", lines)
		}
	})
	t.Run("writeHeader with word exceeding the RFC 5322 line limit", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		msgwriter.err = nil
		lines := msgwriter.writeHeader(HeaderSubject, strings.Repeat("a", maxHeaderLineOctets))
		if msgwriter.err == nil {
			t.Errorf("writeHeader succeeded, expected error for unfoldable word")
		}
		if buffer.Len() != 0 {
			t.Errorf("writeHeader wrote %d bytes, expected none", buffer.Len())
		}
		if lines != 0 {
			t.Errorf("writeHeader reported %d written lines, want 0", lines)
		}
		msgwriter.err = nil
	})
	t.Run("writeHeader with unfoldable word keeps an earlier error", func(t *testing.T) {
		earlierErr := errors.New("earlier error")
		msgwriter.writer = bytes.NewBuffer(nil)
		msgwriter.err = earlierErr
		msgwriter.writeHeader(HeaderSubject, strings.Repeat("a", maxHeaderLineOctets))
		if !errors.Is(msgwriter.err, earlierErr) {
			t.Errorf("writeHeader replaced the earlier error, got: %s", msgwriter.err)
		}
		msgwriter.err = nil
	})
}

func TestMsgWriter_writeBody(t *testing.T) {
	t.Log("We only cover some edge-cases here, most of the functionality is tested already very thoroughly.")

	msgwriter := &msgWriter{
		charset: CharsetUTF8,
		encoder: getEncoder(EncodingQP),
	}
	t.Run("writeBody on NoEncoding", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		message := testMessage(t)
		msgwriter.writeBody(message.parts[0].writeFunc, NoEncoding)
		if msgwriter.err != nil {
			t.Errorf("writeBody failed to write: %s", msgwriter.err)
		}
	})
	t.Run("writeBody on NoEncoding fails on write", func(t *testing.T) {
		msgwriter.writer = failReadWriteSeekCloser{}
		message := testMessage(t)
		msgwriter.writeBody(message.parts[0].writeFunc, NoEncoding)
		if msgwriter.err == nil {
			t.Errorf("writeBody succeeded, expected error")
		}
		if !strings.EqualFold(msgwriter.err.Error(), "bodyWriter io.Copy: intentional write failure") {
			t.Errorf("expected error: bodyWriter io.Copy: intentional write failure, got: %s", msgwriter.err)
		}
	})
	t.Run("writeBody on NoEncoding fails on writeFunc", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		writeFunc := func(io.Writer) (int64, error) {
			return 0, errors.New("intentional write failure")
		}
		msgwriter.writeBody(writeFunc, NoEncoding)
		if msgwriter.err == nil {
			t.Errorf("writeBody succeeded, expected error")
		}
		if !strings.EqualFold(msgwriter.err.Error(), "bodyWriter function: intentional write failure") {
			t.Errorf("expected error: bodyWriter function: intentional write failure, got: %s", msgwriter.err)
		}
	})
	t.Run("writeBody Quoted-Printable fails on write", func(t *testing.T) {
		msgwriter.writer = failReadWriteSeekCloser{}
		message := testMessage(t)
		msgwriter.writeBody(message.parts[0].writeFunc, EncodingQP)
		if msgwriter.err == nil {
			t.Errorf("writeBody succeeded, expected error")
		}
		if !strings.EqualFold(msgwriter.err.Error(), "bodyWriter function: intentional write failure") {
			t.Errorf("expected error: bodyWriter function: intentional write failure, got: %s", msgwriter.err)
		}
	})
	t.Run("writeBody Quoted-Printable fails on writeFunc", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		msgwriter.writer = buffer
		writeFunc := func(io.Writer) (int64, error) {
			return 0, errors.New("intentional write failure")
		}
		msgwriter.writeBody(writeFunc, EncodingQP)
		if msgwriter.err == nil {
			t.Errorf("writeBody succeeded, expected error")
		}
		if !strings.EqualFold(msgwriter.err.Error(), "bodyWriter function: intentional write failure") {
			t.Errorf("expected error: bodyWriter function: intentional write failure, got: %s", msgwriter.err)
		}
	})
	t.Run("writeBody with nil partWriter does not panic", func(t *testing.T) {
		mw := &msgWriter{
			charset: CharsetUTF8,
			encoder: getEncoder(EncodingQP),
			depth:   1,
		}
		mw.partWriter = nil
		writeFunc := func(w io.Writer) (int64, error) {
			return 0, nil
		}
		mw.writeBody(writeFunc, EncodingQP)
	})
}

func TestMsgWriter_writeBody_bufferSizes(t *testing.T) {
	sizes := []int{0, 1, 32*1024 - 1, 32 * 1024, 32*1024 + 1, 100 * 1024}
	encodings := []Encoding{NoEncoding, EncodingUSASCII, EncodingQP, EncodingB64, testUnknownEncoding}
	for _, encoding := range encodings {
		for _, size := range sizes {
			t.Run(fmt.Sprintf("%s with %d bytes", encoding, size), func(t *testing.T) {
				body := testBody(size)
				buffer := bytes.NewBuffer(nil)
				mw := &msgWriter{writer: buffer, charset: CharsetUTF8, encoder: getEncoder(encoding)}
				mw.writeBody(bodyWriteFunc(body), encoding)
				if mw.err != nil {
					t.Fatalf("writeBody failed: %s", mw.err)
				}
				want := encodeBody(t, body, encoding)
				if !bytes.Equal(buffer.Bytes(), want) {
					t.Errorf("writeBody output does not match the encoded body (got %d bytes, want %d bytes)",
						buffer.Len(), len(want))
				}
				if mw.bytesWritten != int64(len(want)) {
					t.Errorf("expected %d bytes written, got %d", len(want), mw.bytesWritten)
				}
			})
		}
	}
	for _, encoding := range encodings {
		for _, size := range []int{10, 100 * 1024} {
			t.Run(fmt.Sprintf("%s with %d bytes fails on short write", encoding, size), func(t *testing.T) {
				mw := &msgWriter{writer: &shortWriter{}, charset: CharsetUTF8, encoder: getEncoder(encoding)}
				mw.writeBody(bodyWriteFunc(testBody(size)), encoding)
				if mw.err == nil {
					t.Fatal("writeBody succeeded, expected error")
				}
				if !errors.Is(mw.err, io.ErrShortWrite) {
					t.Errorf("expected error: %s, got: %s", io.ErrShortWrite, mw.err)
				}
				if !strings.HasPrefix(mw.err.Error(), "bodyWriter io.Copy: ") {
					t.Errorf("expected bodyWriter io.Copy error, got: %s", mw.err)
				}
			})
			t.Run(fmt.Sprintf("%s with %d bytes fails on write after the first buffer", encoding, size),
				func(t *testing.T) {
					mw := &msgWriter{
						writer: &failAfterWriter{limit: 32 * 1024}, charset: CharsetUTF8,
						encoder: getEncoder(encoding),
					}
					mw.writeBody(bodyWriteFunc(testBody(size)), encoding)
					if size <= 32*1024 {
						if mw.err != nil {
							t.Errorf("writeBody failed: %s", mw.err)
						}
						return
					}
					if mw.err == nil {
						t.Fatal("writeBody succeeded, expected error")
					}
					if !strings.EqualFold(mw.err.Error(), "bodyWriter io.Copy: intentional write failure") {
						t.Errorf("expected error: bodyWriter io.Copy: intentional write failure, got: %s", mw.err)
					}
				})
		}
	}
}

// testUnknownEncoding is an Encoding that writeBody does not know. It is written as quoted-printable.
const testUnknownEncoding Encoding = "x-unknown"

// testBody returns size bytes of text with long lines and non-ASCII characters.
func testBody(size int) []byte {
	pattern := []byte("Hello, world! Grüße aus Köln. =?= \t tab\r\nnew line ")
	body := make([]byte, size)
	for i := range body {
		body[i] = pattern[i%len(pattern)]
	}
	return body
}

func bodyWriteFunc(body []byte) func(io.Writer) (int64, error) {
	return func(w io.Writer) (int64, error) {
		n, err := w.Write(body)
		return int64(n), err
	}
}

// encodeBody encodes body into one buffer, as writeBody did before it streamed the body.
func encodeBody(t *testing.T, body []byte, encoding Encoding) []byte {
	t.Helper()
	buffer := bytes.NewBuffer(nil)
	switch encoding {
	case NoEncoding, EncodingUSASCII:
		buffer.Write(body)
	case EncodingQP, testUnknownEncoding:
		writer := quotedprintable.NewWriter(buffer)
		if _, err := writer.Write(body); err != nil {
			t.Fatalf("failed to encode body: %s", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("failed to close encoder: %s", err)
		}
	case EncodingB64:
		lineBreaker := base64LineBreaker{out: buffer}
		writer := base64.NewEncoder(base64.StdEncoding, &lineBreaker)
		if _, err := writer.Write(body); err != nil {
			t.Fatalf("failed to encode body: %s", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("failed to close encoder: %s", err)
		}
		if err := lineBreaker.Close(); err != nil {
			t.Fatalf("failed to close line breaker: %s", err)
		}
	}
	return buffer.Bytes()
}

// shortWriter writes one byte less than it is given and returns no error.
type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	return len(p) - 1, nil
}

// failAfterWriter fails when more than limit bytes are written to it.
type failAfterWriter struct {
	limit int
	n     int
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.n+len(p) > w.limit {
		return 0, errors.New("intentional write failure")
	}
	w.n += len(p)
	return len(p), nil
}

func TestMsgWriter_sanitizeFilename(t *testing.T) {
	tests := []struct {
		given string
		want  string
	}{
		{"test.txt", "test.txt"},
		{"test file.txt", "test file.txt"},
		{"test\\ file.txt", "test_ file.txt"},
		{`"test" file.txt`, "_test_ file.txt"},
		{`test	file	.txt`, "test_file_.txt"},
		{"test\r\nfile.txt", "test__file.txt"},
		{"test\x22file.txt", "test_file.txt"},
		{"test\x2ffile.txt", "test_file.txt"},
		{"test\x3afile.txt", "test_file.txt"},
		{"test\x3cfile.txt", "test_file.txt"},
		{"test\x3efile.txt", "test_file.txt"},
		{"test\x3ffile.txt", "test_file.txt"},
		{"test\x5cfile.txt", "test_file.txt"},
		{"test\x7cfile.txt", "test_file.txt"},
		{"test\x7ffile.txt", "test_file.txt"},
	}
	for _, tt := range tests {
		t.Run(tt.given+"=>"+tt.want, func(t *testing.T) {
			if got := sanitizeFilename(tt.given); got != tt.want {
				t.Errorf("sanitizeFilename failed, expected: %q, got: %q", tt.want, got)
			}
		})
	}
}

func TestMsgWriter_isTSpecial(t *testing.T) {
	tSpecialChars := []byte{
		'(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=',
	}
	nonTSpecialChars := []byte{
		'a', 'b', 'C', '.', '+',
	}
	for _, char := range tSpecialChars {
		if !isTSpecial(char) {
			t.Errorf("expected %q to be a TSpecial character", string(char))
		}
	}
	for _, char := range nonTSpecialChars {
		if isTSpecial(char) {
			t.Errorf("didn't expected %q to be a TSpecial character", string(char))
		}
	}
}
