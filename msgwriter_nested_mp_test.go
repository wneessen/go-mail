// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package mail

import (
	"bytes"
	"strings"
	"testing"
)

func TestMsgWriter_NestedMultipartWithGenContentType(t *testing.T) {
	eml := strings.Join([]string{
		"From: sender@example.com",
		"To: rcpt@example.com",
		"Subject: Nested multipart test",
		"MIME-Version: 1.0",
		`Content-Type: multipart/related; boundary="rel-bound"`,
		"",
		"--rel-bound",
		`Content-Type: multipart/alternative; boundary="alt-bound"`,
		"",
		"--alt-bound",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		"Hello plain",
		"--alt-bound",
		"Content-Type: text/html; charset=UTF-8",
		"",
		"<p>Hello html</p>",
		"--alt-bound--",
		"--rel-bound",
		"Content-Type: image/png",
		"Content-Disposition: inline; filename=\"pixel.png\"",
		"Content-ID: <pixel@example.com>",
		"Content-Transfer-Encoding: base64",
		"",
		"iVBORw0KGgo=",
		"--rel-bound--",
		"",
	}, "\r\n")

	msg, err := EMLToMsgFromString(eml)
	if err != nil {
		t.Fatalf("failed to parse EML: %s", err)
	}

	var buf bytes.Buffer
	if _, err := msg.WriteTo(&buf); err != nil {
		t.Fatalf("failed to write message: %s", err)
	}

	raw := buf.String()
	roundTripped, err := EMLToMsgFromReader(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("failed to re-parse message: %s", err)
	}

	parts := roundTripped.GetParts()
	if len(parts) != 2 {
		t.Fatalf("expected 2 body parts after round-trip, got %d; raw:\n%s", len(parts), raw)
	}
	if len(roundTripped.GetEmbeds()) != 1 {
		t.Fatalf("expected 1 inline embed after round-trip, got %d; raw:\n%s", len(roundTripped.GetEmbeds()), raw)
	}
}
