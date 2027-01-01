// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package mail

import (
	"bytes"
	"mime"
	"mime/multipart"
	netmail "net/mail"
	"strings"
	"testing"
)

func TestEMLMimePartContentTypeParameters(t *testing.T) {
	for _, tc := range []struct {
		name     string
		header   string
		wantName string
		setType  bool
	}{
		{"preserve quoted parameter", "text/calendar; charset=UTF-8; method=REQUEST; name=\"review; weekly.ics\"", "review; weekly.ics", false},
		{"type override resets parameters", "text/calendar; charset=UTF-8; method=REQUEST", "", true},
		{"fallback for malformed parameter", "text/calendar; charset=UTF-8; broken", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eml := "From: sender@example.net\nTo: reader@example.net\n" +
				"Content-Type: multipart/mixed; boundary=parts\n\n" +
				"--parts\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 7bit\n\nHello\n" +
				"--parts\nContent-Type: " + tc.header +
				"\nContent-Transfer-Encoding: 7bit\n\nBEGIN:VCALENDAR\nEND:VCALENDAR\n--parts--\n"
			parsed, err := EMLToMsgFromString(eml)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed.parts) != 2 {
				t.Fatalf("got %d parts, want 2", len(parsed.parts))
			}
			if tc.setType {
				parsed.parts[1].SetContentType(TypeTextPlain)
			}

			for range 2 {
				var buf bytes.Buffer
				if _, err := parsed.WriteTo(&buf); err != nil {
					t.Fatal(err)
				}
				msg, err := netmail.ReadMessage(&buf)
				if err != nil {
					t.Fatal(err)
				}
				_, outer, err := mime.ParseMediaType(msg.Header.Get("Content-Type"))
				if err != nil {
					t.Fatal(err)
				}
				parts := multipart.NewReader(msg.Body, outer["boundary"])
				if _, err := parts.NextPart(); err != nil {
					t.Fatal(err)
				}
				part, err := parts.NextPart()
				if err != nil {
					t.Fatal(err)
				}
				mediaType, params, err := mime.ParseMediaType(part.Header.Get("Content-Type"))
				if err != nil {
					t.Fatal(err)
				}
				wantType, wantMethod := "text/calendar", ""
				if tc.setType {
					wantType = "text/plain"
				}
				if tc.wantName != "" {
					wantMethod = "REQUEST"
				}
				if mediaType != wantType || params["method"] != wantMethod || params["name"] != tc.wantName || !strings.EqualFold(params["charset"], "UTF-8") {
					t.Errorf("got Content-Type %q with %v, want %s, method %q, name %q, UTF-8", mediaType, params, wantType, wantMethod, tc.wantName)
				}
			}
		})
	}
}
