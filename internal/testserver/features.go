// SPDX-FileCopyrightText: The go-mail Authors
//
// SPDX-License-Identifier: MIT

package testserver

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Feature is a SMTP service extension for the test server.
type Feature string

const (
	// Feature8BitMIME offers the 8BITMIME extension (RFC 6152).
	Feature8BitMIME Feature = "8BITMIME"

	// FeatureDSN offers the DSN extension (RFC 3461).
	FeatureDSN Feature = "DSN"

	// FeatureEnhancedStatusCodes offers the ENHANCEDSTATUSCODES extension (RFC 2034).
	FeatureEnhancedStatusCodes Feature = "ENHANCEDSTATUSCODES"

	// FeatureSMTPUTF8 offers the SMTPUTF8 extension (RFC 6531).
	FeatureSMTPUTF8 Feature = "SMTPUTF8"

	// FeatureSTARTTLS offers the STARTTLS extension (RFC 3207).
	FeatureSTARTTLS Feature = "STARTTLS"
)

// FeatureAuth returns the AUTH extension (RFC 4954) with the given SASL mechanisms.
func FeatureAuth(mechs ...string) Feature {
	return Feature(strings.Join(append([]string{"AUTH"}, mechs...), " "))
}

// FeatureSize returns the SIZE extension (RFC 1870) with the given maximum message size
// in bytes.
func FeatureSize(size int) Feature {
	return Feature("SIZE " + strconv.Itoa(size))
}

// Features returns the given features as the extension lines in an EHLO reply.
func Features(features ...Feature) string {
	if len(features) == 0 {
		return ""
	}
	last := len(features) - 1
	lines := make([]string, len(features))
	for i, feature := range features[:last] {
		lines[i] = fmt.Sprintf("%d-%s", smtpCodeOkay, feature)
	}
	lines[last] = fmt.Sprintf("%d %s", smtpCodeOkay, features[last])
	return strings.Join(lines, "\r\n")
}

// commonFeatures are the extensions most tests need.
var commonFeatures = []Feature{Feature8BitMIME, FeatureDSN, FeatureSMTPUTF8}

// CommonFeatures returns the extension lines in an EHLO reply for the given features, followed
// by 8BITMIME, DSN and SMTPUTF8.
func CommonFeatures(extra ...Feature) string {
	return Features(slices.Concat(extra, commonFeatures)...)
}
