package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

const (
	dialTimeout      = 10 * time.Second
	handshakeTimeout = 15 * time.Second
)

type closeWriter interface {
	CloseWrite() error
}

func run(proxyAddr, host, port string, stdin io.Reader, stdout, stderr io.Writer) int {
	if proxyAddr == "" || host == "" || port == "" {
		fmt.Fprintln(stderr, "usage: sandbox-ssh-connect <proxy-addr> <host> <port>")
		return 2
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, dialTimeout)
	if err != nil {
		fmt.Fprintf(stderr, "sandbox-ssh-connect: could not connect to sandbox proxy %s: %v\n", proxyAddr, err)
		return 1
	}
	defer conn.Close()

	target := net.JoinHostPort(host, port)
	conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		fmt.Fprintf(stderr, "sandbox-ssh-connect: failed writing CONNECT for %s: %v\n", target, err)
		return 1
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		fmt.Fprintf(stderr, "sandbox-ssh-connect: failed reading proxy response for %s: %v\n", target, err)
		return 1
	}
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "sandbox-ssh-connect: sandbox proxy blocked SSH connection to %s (%s)\n", target, resp.Status)
		return 1
	}
	conn.SetDeadline(time.Time{})

	// Forward stdin -> proxy in the background and propagate EOF as TCP
	// half-close so the remote server can finish writing before closing.
	go func() {
		_, _ = io.Copy(conn, stdin)
		if cw, ok := conn.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
	}()

	// Once the remote server closes its sending side, exit so ssh sees EOF on
	// ProxyCommand stdout without blocking on an open stdin pipe.
	if _, err := io.Copy(stdout, br); err != nil {
		fmt.Fprintf(stderr, "sandbox-ssh-connect: stream error for %s: %v\n", target, err)
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: sandbox-ssh-connect <proxy-addr> <host> <port>")
		os.Exit(2)
	}
	os.Exit(run(os.Args[1], os.Args[2], os.Args[3], os.Stdin, os.Stdout, os.Stderr))
}
