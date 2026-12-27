// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package crlf

import (
	"bytes"
	"errors"
	"testing"
)

func TestWriter(t *testing.T) {
	tests := []struct {
		name   string
		writes []string
		want   string
	}{
		{"no line breaks", []string{"abc"}, "abc"},
		{"empty write", []string{""}, ""},
		{"CRLF is kept", []string{"a\r\nb\r\n"}, "a\r\nb\r\n"},
		{"bare CR", []string{"a\rb"}, "a\r\nb"},
		{"bare LF", []string{"a\nb"}, "a\r\nb"},
		{"bare CR before a dot", []string{"a\r.\r\nb"}, "a\r\n.\r\nb"},
		{"bare CR before CRLF", []string{"a\r\r\nb"}, "a\r\n\r\nb"},
		{"LF CR", []string{"a\n\rb"}, "a\r\n\r\nb"},
		{"CR CR", []string{"\r\r"}, "\r\n\r\n"},
		{"trailing bare CR", []string{"a\r"}, "a\r\n"},
		{"CRLF split across writes", []string{"a\r", "\nb"}, "a\r\nb"},
		{"bare CR split across writes", []string{"a\r", "b"}, "a\r\nb"},
		{"CR, empty write, LF", []string{"a\r", "", "\nb"}, "a\r\nb"},
		{"single bytes", []string{"a", "\r", ".", "\r", "\n"}, "a\r\n.\r\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			buffer := bytes.NewBuffer(nil)
			writer := NewWriter(buffer)
			for _, data := range tt.writes {
				n, err := writer.Write([]byte(data))
				if err != nil {
					t.Fatalf("failed to write: %s", err)
				}
				if n != len(data) {
					t.Errorf("expected Write to consume %d bytes, got %d", len(data), n)
				}
			}
			if err := writer.Flush(); err != nil {
				t.Fatalf("failed to flush: %s", err)
			}
			if got := buffer.String(); got != tt.want {
				t.Errorf("expected %q, got %q", tt.want, got)
			}
		})
	}
	t.Run("Flush without pending CR writes nothing", func(t *testing.T) {
		buffer := bytes.NewBuffer(nil)
		if err := NewWriter(buffer).Flush(); err != nil {
			t.Fatalf("failed to flush: %s", err)
		}
		if buffer.Len() != 0 {
			t.Errorf("expected no output, got %q", buffer.String())
		}
	})
	t.Run("write errors are returned", func(t *testing.T) {
		for _, data := range []string{"abc", "a\nb", "a\rb", "\r\n"} {
			writer := NewWriter(failingWriter{})
			n, err := writer.Write([]byte(data))
			if err == nil {
				err = writer.Flush()
			}
			if !errors.Is(err, errWrite) {
				t.Errorf("%q: expected write error, got: %v", data, err)
			}
			if n > len(data) {
				t.Errorf("%q: expected at most %d consumed bytes, got %d", data, len(data), n)
			}
		}
	})
}

func TestWriteCloser(t *testing.T) {
	t.Run("Close writes a pending CR and closes", func(t *testing.T) {
		closer := &recordingCloser{}
		writer := NewWriteCloser(closer)
		if _, err := writer.Write([]byte("a\r")); err != nil {
			t.Fatalf("failed to write: %s", err)
		}
		if err := writer.Close(); err != nil {
			t.Fatalf("failed to close: %s", err)
		}
		if got := closer.String(); got != "a\r\n" {
			t.Errorf("expected %q, got %q", "a\r\n", got)
		}
		if !closer.closed {
			t.Error("expected underlying writer to be closed")
		}
	})
	t.Run("Close closes even if the pending CR cannot be written", func(t *testing.T) {
		closer := &recordingCloser{failWrites: true}
		writer := NewWriteCloser(closer)
		writer.cr = true
		if err := writer.Close(); !errors.Is(err, errWrite) {
			t.Errorf("expected write error, got: %v", err)
		}
		if !closer.closed {
			t.Error("expected underlying writer to be closed")
		}
	})
	t.Run("Close returns the close error", func(t *testing.T) {
		closer := &recordingCloser{failClose: true}
		if err := NewWriteCloser(closer).Close(); !errors.Is(err, errClose) {
			t.Errorf("expected close error, got: %v", err)
		}
	})
}

var (
	errWrite = errors.New("write failed")
	errClose = errors.New("close failed")
)

// failingWriter fails every write.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errWrite
}

// recordingCloser records writes and whether it was closed.
type recordingCloser struct {
	bytes.Buffer
	closed     bool
	failWrites bool
	failClose  bool
}

func (r *recordingCloser) Write(p []byte) (int, error) {
	if r.failWrites {
		return 0, errWrite
	}
	return r.Buffer.Write(p)
}

func (r *recordingCloser) Close() error {
	r.closed = true
	if r.failClose {
		return errClose
	}
	return nil
}
