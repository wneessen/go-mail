// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package testserver

import (
	"testing"

	"github.com/wneessen/go-mail/smtp"
)

func TestFeatureAuth(t *testing.T) {
	tests := []struct {
		name  string
		mechs []string
		want  Feature
	}{
		{"without mechanisms", nil, "AUTH"},
		{"one mechanism", []string{"PLAIN"}, "AUTH PLAIN"},
		{
			"multiple mechanisms",
			[]string{"PLAIN", "LOGIN", "SCRAM-SHA-256"},
			"AUTH PLAIN LOGIN SCRAM-SHA-256",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := FeatureAuth(tt.mechs...); got != tt.want {
				t.Errorf("expected %q, got: %q", tt.want, got)
			}
		})
	}
}

func TestFeatureSize(t *testing.T) {
	if got := FeatureSize(35651584); got != "SIZE 35651584" {
		t.Errorf("expected %q, got: %q", "SIZE 35651584", got)
	}
}

func TestFeatures(t *testing.T) {
	tests := []struct {
		name     string
		features []Feature
		want     string
	}{
		{"without features", nil, ""},
		{"one feature", []Feature{FeatureDSN}, "250 DSN"},
		{"two features", []Feature{FeatureDSN, FeatureSTARTTLS}, "250-DSN\r\n250 STARTTLS"},
		{
			"same as the hand-written test feature set",
			[]Feature{FeatureAuth("PLAIN"), Feature8BitMIME, FeatureDSN, FeatureSTARTTLS, FeatureSMTPUTF8},
			testFeatureSet,
		},
		{
			"all constants in the given order",
			[]Feature{FeatureSMTPUTF8, FeatureSTARTTLS, FeatureEnhancedStatusCodes, FeatureDSN, Feature8BitMIME},
			"250-SMTPUTF8\r\n250-STARTTLS\r\n250-ENHANCEDSTATUSCODES\r\n250-DSN\r\n250 8BITMIME",
		},
		{
			"custom features are used as given",
			[]Feature{"starttls", "AUTH ", "size 1024"},
			"250-starttls\r\n250-AUTH \r\n250 size 1024",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Features(tt.features...); got != tt.want {
				t.Errorf("expected %q, got: %q", tt.want, got)
			}
		})
	}
}

func TestCommonFeatures(t *testing.T) {
	tests := []struct {
		name  string
		extra []Feature
		want  string
	}{
		{"without extra features", nil, "250-8BITMIME\r\n250-DSN\r\n250 SMTPUTF8"},
		{
			"extra features come first",
			[]Feature{FeatureAuth("PLAIN"), FeatureSTARTTLS},
			"250-AUTH PLAIN\r\n250-STARTTLS\r\n250-8BITMIME\r\n250-DSN\r\n250 SMTPUTF8",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := CommonFeatures(tt.extra...); got != tt.want {
				t.Errorf("expected %q, got: %q", tt.want, got)
			}
		})
	}
}

func TestFeatures_EHLO(t *testing.T) {
	t.Run("server sends the features in its EHLO reply", func(t *testing.T) {
		server := New(t, &Config{FeatureSet: Features(FeatureDSN, FeatureSize(1024), FeatureSTARTTLS)})
		textProto := dial(t, server)
		code, msg := cmd(t, textProto, "EHLO localhost")
		if code != smtpCodeOkay {
			t.Fatalf("expected EHLO to return %d, got: %d (%s)", smtpCodeOkay, code, msg)
		}
		want := "localhost.localdomain\nDSN\nSIZE 1024\nSTARTTLS"
		if msg != want {
			t.Errorf("expected EHLO response %q, got: %q", want, msg)
		}
	})
	t.Run("smtp client detects the features", func(t *testing.T) {
		server := New(t, &Config{FeatureSet: Features(
			FeatureAuth("PLAIN", "LOGIN"), Feature8BitMIME, FeatureDSN, FeatureEnhancedStatusCodes,
			FeatureSize(35651584), FeatureSMTPUTF8, FeatureSTARTTLS,
		)})
		client, err := smtp.Dial(server.Addr())
		if err != nil {
			t.Fatalf("failed to dial test server: %s", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		if err = client.Hello("localhost"); err != nil {
			t.Fatalf("failed to send EHLO: %s", err)
		}
		wantExtensions := map[string]string{
			"AUTH":                "PLAIN LOGIN",
			"8BITMIME":            "",
			"DSN":                 "",
			"ENHANCEDSTATUSCODES": "",
			"SIZE":                "35651584",
			"SMTPUTF8":            "",
			"STARTTLS":            "",
		}
		for ext, wantParam := range wantExtensions {
			ok, param := client.Extension(ext)
			if !ok {
				t.Errorf("expected server to offer extension %s", ext)
			}
			if param != wantParam {
				t.Errorf("expected parameter of extension %s to be %q, got: %q", ext, wantParam, param)
			}
		}
	})
	t.Run("smtp client detects no features without features", func(t *testing.T) {
		server := New(t, &Config{FeatureSet: Features()})
		client, err := smtp.Dial(server.Addr())
		if err != nil {
			t.Fatalf("failed to dial test server: %s", err)
		}
		t.Cleanup(func() { _ = client.Close() })
		if err = client.Hello("localhost"); err != nil {
			t.Fatalf("failed to send EHLO: %s", err)
		}
		if got := client.HelloResponse(); got != "localhost.localdomain" {
			t.Errorf("expected hello response %q, got: %q", "localhost.localdomain", got)
		}
		for _, ext := range []Feature{Feature8BitMIME, FeatureDSN, FeatureSTARTTLS, FeatureSMTPUTF8, "AUTH"} {
			if ok, _ := client.Extension(string(ext)); ok {
				t.Errorf("expected server not to offer extension %s", ext)
			}
		}
	})
}
