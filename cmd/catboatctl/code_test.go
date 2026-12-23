// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

func TestNormalizeCode(t *testing.T) {
	const key = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	for _, c := range []struct {
		in, want string
		err      error
	}{
		{"123456", "123456", nil},
		{"123 456", "123456", nil},
		{"123-456", "123456", nil},
		{"１２３４５６", "123456", nil},
		{"１２３\u3000４５６", "123456", nil},
		{"123\u00a0456", "123456", nil},
		{"\u200b123\u2013456\ufeff", "123456", nil},
		{"12345", "", errCodeFormat},
		{"1234567", "", errCodeFormat},
		{"12a456", "", errCodeFormat},
		{"", "", errCodeFormat},
		{key, "", errCodeIsSetupKey},
		{"jbsw y3dp ehpk 3pxp", "", errCodeIsSetupKey},
		{"otpauth://totp/Catboat:admin?secret=" + key + "&issuer=Catboat", "", errCodeIsSetupKey},
		{strings.Repeat("A", 65), "", errCodeFormat},
	} {
		got, err := normalizeCode(c.in)
		if got != c.want || !errors.Is(err, c.err) {
			t.Errorf("normalizeCode(%q) = %q, %v; want %q, %v", c.in, got, err, c.want, c.err)
		}
	}
}

func TestOneTimeCode(t *testing.T) {
	t.Setenv("CATBOAT_TOTP", "")
	if c, err := oneTimeCode("123 456"); c != "123456" || err != nil {
		t.Fatalf("--totp: %q %v", c, err)
	}
	if _, err := oneTimeCode("JBSWY3DPEHPK3PXP"); !errors.Is(err, errCodeIsSetupKey) {
		t.Fatalf("--totp with a setup key: %v", err)
	}
	t.Setenv("CATBOAT_TOTP", "１２３-４５６")
	if c, err := oneTimeCode(""); c != "123456" || err != nil {
		t.Fatalf("$CATBOAT_TOTP: %q %v", c, err)
	}
	t.Setenv("CATBOAT_TOTP", "")
	old := stdin
	t.Cleanup(func() { stdin = old })
	stdin = bufio.NewReader(strings.NewReader("654 321\n"))
	if c, err := oneTimeCode(""); c != "654321" || err != nil {
		t.Fatalf("stdin: %q %v", c, err)
	}
	// Not a terminal: a wrong code is not asked for again.
	oldAsk := askAgain
	t.Cleanup(func() { askAgain = oldAsk })
	askAgain = func() bool { return false }
	stdin = bufio.NewReader(strings.NewReader("12345\n123456\n"))
	if _, err := oneTimeCode(""); !errors.Is(err, errCodeFormat) {
		t.Fatalf("stdin with 5 digits: %v", err)
	}
	// A person is asked again, up to three times.
	askAgain = func() bool { return true }
	stdin = bufio.NewReader(strings.NewReader("JBSWY3DPEHPK3PXP\n12345\n123 456\n"))
	if c, err := oneTimeCode(""); c != "123456" || err != nil {
		t.Fatalf("third try: %q %v", c, err)
	}
	stdin = bufio.NewReader(strings.NewReader("1\n2\n3\n123456\n"))
	if _, err := oneTimeCode(""); !errors.Is(err, errCodeFormat) {
		t.Fatalf("after three tries: %v", err)
	}
}
