// Copyright 2026 Packet Boats
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/packet-boats/catboatctl/internal/client"
)

// Config is the saved login: where the control plane is, the pinned CA and
// the session token.
type Config struct {
	Server     string `json:"server"`      // https://host:port
	ServerName string `json:"server_name"` // TLS name; default: host of Server
	CASHA256   string `json:"ca_sha256"`
	Token      string `json:"token,omitempty"`
	Login      string `json:"login,omitempty"`
}

func configPath() string {
	if p := os.Getenv("CATBOAT_CONFIG"); p != "" {
		return p
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "catboat", "config.json")
}

func loadConfig() (*Config, error) {
	raw, err := os.ReadFile(configPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("not logged in; run catboatctl login")
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", configPath(), err)
	}
	return &c, nil
}

func saveConfig(c *Config) error {
	p := configPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, _ := json.MarshalIndent(c, "", "  ")
	return os.WriteFile(p, append(raw, '\n'), 0o600)
}

func normalizeFingerprint(s string) string {
	s = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:")
	return strings.ReplaceAll(s, ":", "")
}

// pinnedTLS trusts the control plane only through the CA with the pinned
// fingerprint, the same way Agents enroll. There is no trust on first use.
func pinnedTLS(serverName, fingerprint string) *tls.Config {
	want := normalizeFingerprint(fingerprint)
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         serverName,
		InsecureSkipVerify: true, // replaced by VerifyPeerCertificate
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("server sent no certificate")
			}
			var ca *x509.Certificate
			for _, der := range raw[1:] {
				sum := sha256.Sum256(der)
				if hex.EncodeToString(sum[:]) == want {
					c, err := x509.ParseCertificate(der)
					if err != nil {
						return err
					}
					ca = c
				}
			}
			if ca == nil {
				return errors.New("control plane CA does not match the pinned fingerprint")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			pool.AddCert(ca)
			_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: serverName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
			return err
		},
	}
}

// requestTimeout bounds each Admin API request; a command that waits on
// Hosts raises it before it calls api.
var requestTimeout = 60 * time.Second

func newClient(c *Config) (*client.Client, error) {
	name := c.ServerName
	if name == "" {
		u, err := url.Parse(c.Server)
		if err != nil {
			return nil, err
		}
		name = u.Hostname()
	}
	hc := &http.Client{Timeout: requestTimeout, Transport: &http.Transport{TLSClientConfig: pinnedTLS(name, c.CASHA256)}}
	opts := []client.ClientOption{client.WithHTTPClient(hc), client.WithRequestEditorFn(func(_ context.Context, r *http.Request) error {
		r.Header.Set("User-Agent", "catboatctl/"+version)
		if c.Token != "" {
			r.Header.Set("Authorization", "Bearer "+c.Token)
		}
		return nil
	})}
	return client.NewClient(c.Server, opts...)
}

// apiError is a problem+json response.
type apiError struct {
	Status int
	client.Problem
}

func (e *apiError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (%s)", e.Title, e.Code)
	if e.Detail != nil && *e.Detail != "" {
		fmt.Fprintf(&b, ": %s", *e.Detail)
	}
	if e.Entitlement != nil {
		fmt.Fprintf(&b, "\n  %s: %d of %d (%s edition)", *e.Entitlement, deref(e.Current), deref(e.Limit), deref(e.Edition))
	}
	if e.ExistingId != nil {
		fmt.Fprintf(&b, "\n  existing: %s", *e.ExistingId)
	}
	if e.Errors != nil {
		for _, fe := range *e.Errors {
			fmt.Fprintf(&b, "\n  %s: %s (%s)", fe.Path, fe.Message, fe.Code)
		}
	}
	if e.RequestId != nil {
		fmt.Fprintf(&b, "\n  request id: %s", *e.RequestId)
	}
	return b.String()
}

// decode reads a response into T, or returns the problem it carries.
func decode[T any](resp *http.Response, err error) (T, error) {
	var v T
	if err != nil {
		return v, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return v, err
	}
	if resp.StatusCode >= 300 {
		e := &apiError{Status: resp.StatusCode}
		if json.Unmarshal(body, &e.Problem) != nil || e.Code == "" {
			e.Title, e.Code = resp.Status, "http_error"
			d := strings.TrimSpace(string(body))
			e.Detail = &d
		}
		return v, e
	}
	if len(body) > 0 {
		err = json.Unmarshal(body, &v)
	}
	return v, err
}
