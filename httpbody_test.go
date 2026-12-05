package main

import (
	"net"
	"testing"
	"time"
)

func evilServer(t *testing.T, resp string) net.Conn {
	t.Helper()
	c1, c2 := net.Pipe()
	go func() {
		c2.SetDeadline(time.Now().Add(2 * time.Second))
		c2.Write([]byte(resp))
	}()
	c1.SetDeadline(time.Now().Add(2 * time.Second))
	return c1
}

func TestReadHTTPBodyEvilHeaders(t *testing.T) {
	for _, resp := range []string{
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n",
		"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffff\r\n",
		"HTTP/1.1 200 OK\r\nContent-Length: 9000000000000\r\n\r\n",
	} {
		if _, _, err := readHTTPBody(evilServer(t, resp)); err == nil {
			t.Fatalf("expected error for %q", resp)
		}
	}
}

func TestValidDomainPermissive(t *testing.T) {
	for _, d := range []string{"example.com", "example.com.", "_dmarc.example.com", "xn--nxasmq6b.example"} {
		if !validDomain(d) {
			t.Fatalf("should accept %q", d)
		}
	}
	for _, d := range []string{"http://example.com", "a..b", "exa mple.com", ""} {
		if validDomain(d) {
			t.Fatalf("should reject %q", d)
		}
	}
}
