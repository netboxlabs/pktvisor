/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/. */

package client

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestGetServerVersionOverIPv6Loopback(t *testing.T) {
	ln, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		t.Skipf("no IPv6 loopback: %v", err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/metrics/app" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintf(w, `{"app":{"version":%q}}`, VisorVersionNum)
	}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	defer srv.Close()

	c := &client{config: ClientConfig{Host: "::1", Port: ln.Addr().(*net.TCPAddr).Port, Protocol: "http"}}
	if got := c.GetServerVersion(); got != VisorVersionNum {
		t.Fatalf("got %q, want %q", got, VisorVersionNum)
	}
}

func TestURLAcceptsEveryHostForm(t *testing.T) {
	cases := []struct {
		host     string
		wantHost string
	}{
		{"localhost", "localhost:10853"},
		{"192.0.2.10", "192.0.2.10:10853"},
		{"::1", "[::1]:10853"},
		{"[::1]", "[::1]:10853"},
		{"2001:db8::1", "[2001:db8::1]:10853"},
	}
	for _, tc := range cases {
		c := &client{config: ClientConfig{Host: tc.host, Port: 10853, Protocol: "http"}}
		req, err := http.NewRequest("GET", c.url("/api/v1/metrics/app"), nil)
		if err != nil {
			t.Errorf("host %q: %v", tc.host, err)
			continue
		}
		if req.URL.Host != tc.wantHost {
			t.Errorf("host %q: got %q, want %q", tc.host, req.URL.Host, tc.wantHost)
		}
		if req.URL.Path != "/api/v1/metrics/app" {
			t.Errorf("host %q: got path %q", tc.host, req.URL.Path)
		}
	}
}
