package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestRunConnectsAndStreamsWithHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var seenHost string
	var seenMethod string
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		seenMethod = req.Method
		seenHost = req.Host
		fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		data, _ := io.ReadAll(br)
		_, _ = conn.Write(append([]byte("echo:"), data...))
	}()

	var stdout, stderr bytes.Buffer
	code := run(ln.Addr().String(), "github.com", "22", strings.NewReader("SSH-2.0-test\n"), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() = %d, stderr = %q", code, stderr.String())
	}
	if seenMethod != http.MethodConnect || seenHost != "github.com:22" {
		t.Errorf("proxy saw %s %s, want CONNECT github.com:22", seenMethod, seenHost)
	}
	if stdout.String() != "echo:SSH-2.0-test\n" {
		t.Errorf("stdout = %q, want %q", stdout.String(), "echo:SSH-2.0-test\n")
	}
}

func TestRunBracketsIPv6Targets(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	seen := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		req, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		seen <- req.Host
		fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	}()

	var stdout, stderr bytes.Buffer
	code := run(ln.Addr().String(), "2001:db8::1", "2222", strings.NewReader(""), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("run() = %d, stderr = %q", code, stderr.String())
	}
	if got := <-seen; got != "[2001:db8::1]:2222" {
		t.Errorf("proxy saw host %q, want [2001:db8::1]:2222", got)
	}
}

func TestRunReportsProxyRejection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		fmt.Fprintf(conn, "HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n")
	}()

	var stdout, stderr bytes.Buffer
	code := run(ln.Addr().String(), "blocked.example", "22", strings.NewReader(""), &stdout, &stderr)
	if code != 1 {
		t.Fatalf("run() = %d, want 1", code)
	}
	if !strings.Contains(stderr.String(), "blocked SSH connection to blocked.example:22") {
		t.Errorf("stderr = %q, want blocked message", stderr.String())
	}
}
