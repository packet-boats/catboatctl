// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"unicode"
)

// One-time codes as people type or paste them: "123 456", "123-456",
// full-width digits, a no-break space from a copied page. The control plane
// reads codes the same way; catboatctl checks first, so a mistake is caught
// before the password is sent.

var (
	errCodeFormat     = errors.New("Type the 6-digit code from your authenticator app.")
	errCodeIsSetupKey = errors.New("This is your authenticator's setup key, not a code. Add it to your authenticator app, then type the 6-digit code the app shows.")
)

// normalizeCode returns the six ASCII digits of a one-time code, without
// white space of any kind, zero-width characters, hyphens or dashes, and
// with full-width digits read as ASCII; or errCodeIsSetupKey for an
// authenticator setup key or otpauth:// URI, or errCodeFormat.
func normalizeCode(in string) (string, error) {
	if len(in) > 512 {
		return "", errCodeFormat
	}
	var b strings.Builder
	for _, r := range in {
		switch {
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		case r >= '０' && r <= '９':
			b.WriteRune('0' + (r - '０'))
		case codeFiller(r):
		default:
			return "", classifyCode(in)
		}
	}
	if b.Len() != 6 {
		return "", classifyCode(in)
	}
	return b.String(), nil
}

func codeFiller(r rune) bool {
	switch r {
	case '\u200b', '\u200c', '\u200d', '\u2060', '\ufeff', '\u2212':
		return true
	}
	return unicode.IsSpace(r) || unicode.Is(unicode.Zs, r) || unicode.Is(unicode.Pd, r)
}

// classifyCode: an otpauth:// URI, or 16 to 64 Base32 characters with
// spaces allowed, is a setup key.
func classifyCode(in string) error {
	s := strings.TrimSpace(in)
	if len(s) >= 10 && strings.EqualFold(s[:10], "otpauth://") {
		return errCodeIsSetupKey
	}
	n := 0
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '2' && r <= '7':
			n++
		case r == '=' || unicode.IsSpace(r) || unicode.Is(unicode.Zs, r):
		default:
			return errCodeFormat
		}
	}
	if n >= 16 && n <= 64 {
		return errCodeIsSetupKey
	}
	return errCodeFormat
}

// askAgain is whether a person types at the prompts.
var askAgain = func() bool { return isTerminal(os.Stdin) }

// oneTimeCode is the code from --totp, else $CATBOAT_TOTP, else asked for.
// On a terminal a code that isn't one is asked for again, up to three times.
func oneTimeCode(flag string) (string, error) {
	if flag == "" {
		flag = os.Getenv("CATBOAT_TOTP")
	}
	if flag != "" {
		return normalizeCode(flag)
	}
	for try := 1; ; try++ {
		in, err := readLine("one-time code: ")
		if err != nil {
			return "", err
		}
		code, err := normalizeCode(in)
		if err == nil || try == 3 || !askAgain() {
			return code, err
		}
		fmt.Fprintln(os.Stderr, err)
	}
}
