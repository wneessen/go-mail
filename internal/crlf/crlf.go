// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

// Package crlf converts bare CR and bare LF line breaks into CRLF.
//
// RFC 5321, section 2.3.8 and RFC 2045, sections 2.7 and 2.8 only
// allow CR and LF in mail data as a CRLF pair.
package crlf

import (
	"bytes"
	"io"
)

// lineBreak is the only line break allowed in mail data.
var lineBreak = []byte("\r\n")

// Writer converts bare CR and bare LF into CRLF and writes the result to
// the underlying io.Writer.
type Writer struct {
	writer io.Writer
	cr     bool
}

// NewWriter returns a new Writer that writes to w.
func NewWriter(w io.Writer) *Writer {
	return &Writer{writer: w}
}

// Write converts bare CR and bare LF into CRLF and writes the result to the
// underlying io.Writer.
func (w *Writer) Write(payload []byte) (int, error) {
	written := 0
	for written < len(payload) {
		if w.cr {
			w.cr = false
			if _, err := w.writer.Write(lineBreak); err != nil {
				return written, err
			}
			if payload[written] == '\n' {
				written++
			}
			continue
		}
		idx := bytes.IndexAny(payload[written:], "\r\n")
		if idx < 0 {
			if _, err := w.writer.Write(payload[written:]); err != nil {
				return written, err
			}
			return len(payload), nil
		}
		if _, err := w.writer.Write(payload[written : written+idx]); err != nil {
			return written, err
		}
		written += idx
		if payload[written] == '\r' {
			w.cr = true
			written++
			continue
		}
		if _, err := w.writer.Write(lineBreak); err != nil {
			return written, err
		}
		written++
	}
	return written, nil
}

// Flush writes a held-back CR as CRLF.
func (w *Writer) Flush() error {
	if !w.cr {
		return nil
	}
	w.cr = false
	_, err := w.writer.Write(lineBreak)
	return err
}

// WriteCloser lets a Writer satisfy the WriteCloser interface.
type WriteCloser struct {
	*Writer
	closer io.Closer
}

// NewWriteCloser returns a new WriteCloser.
func NewWriteCloser(wc io.WriteCloser) *WriteCloser {
	return &WriteCloser{Writer: NewWriter(wc), closer: wc}
}

// Close writes a held-back CR as CRLF and closes the underlying io.WriteCloser.
// The underlying io.WriteCloser is closed even if the CRLF cannot be written.
func (w *WriteCloser) Close() error {
	flushErr := w.Flush()
	if err := w.closer.Close(); err != nil {
		return err
	}
	return flushErr
}
