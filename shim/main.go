// Copyright (C) 2026 Artur Dzottsoev
// SPDX-License-Identifier: AGPL-3.0-only

// bob-tls-shim: local plain-TCP listener that re-originates each connection
// to Alice over TLS with a Chrome ClientHello (uTLS), presenting Bob's client
// certificate. relay.py (Bob, tls=false) dials this shim instead of Alice.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

var (
	listen    = flag.String("listen", "127.0.0.1:8443", "plain TCP listen address")
	connect   = flag.String("connect", "", "Alice TLS endpoint host:port (required)")
	sni       = flag.String("sni", "", "TLS server name (SNI + cert verification, required)")
	certFile  = flag.String("cert", "/etc/abrelay/certs/bob.crt", "client certificate (PEM)")
	keyFile   = flag.String("key", "/etc/abrelay/certs/bob.key", "client key (PEM)")
	caFile    = flag.String("ca", "", "CA bundle for server verification (default: system roots)")
	insecure  = flag.Bool("insecure", false, "skip server certificate verification (testing only)")
	hsTimeout = flag.Duration("handshake-timeout", 20*time.Second, "dial + TLS handshake timeout")
	keepalive = flag.Duration("keepalive", 30*time.Second, "TCP keepalive period")
)

func loadConfig() (*utls.Config, error) {
	pair, err := utls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		return nil, fmt.Errorf("client cert: %w", err)
	}
	cfg := &utls.Config{
		ServerName:         *sni,
		Certificates:       []utls.Certificate{pair},
		InsecureSkipVerify: *insecure,
	}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("no certificates in CA file")
		}
		cfg.RootCAs = pool
	}
	return cfg, nil
}

func dialAlice(cfg *utls.Config) (*utls.UConn, error) {
	d := net.Dialer{Timeout: *hsTimeout, KeepAlive: *keepalive}
	raw, err := d.Dial("tcp", *connect)
	if err != nil {
		return nil, err
	}
	uc := utls.UClient(raw, cfg.Clone(), utls.HelloChrome_Auto)
	_ = raw.SetDeadline(time.Now().Add(*hsTimeout))
	if err := uc.Handshake(); err != nil {
		raw.Close()
		return nil, fmt.Errorf("handshake: %w", err)
	}
	_ = raw.SetDeadline(time.Time{})
	st := uc.ConnectionState()
	// Bob speaks HTTP/1.1 WebSocket inside; an h2 selection would break it.
	if st.NegotiatedProtocol == "h2" {
		uc.Close()
		return nil, errors.New("server negotiated h2; relay needs http/1.1")
	}
	log.Printf("connected to %s: %s alpn=%q resumed=%v", *connect,
		tls.VersionName(st.Version), st.NegotiatedProtocol, st.DidResume)
	return uc, nil
}

func handle(local net.Conn, cfg *utls.Config) {
	defer local.Close()
	remote, err := dialAlice(cfg)
	if err != nil {
		log.Printf("%s: dial alice: %v", local.RemoteAddr(), err)
		return
	}
	defer remote.Close()
	var once sync.Once
	done := make(chan struct{})
	pipe := func(dst io.Writer, src io.Reader) {
		_, _ = io.Copy(dst, src)
		once.Do(func() { close(done) })
	}
	go pipe(remote, local)
	go pipe(local, remote)
	<-done // either side finished: tear down both
	log.Printf("%s: closed", local.RemoteAddr())
}

func main() {
	flag.Parse()
	if *connect == "" || *sni == "" {
		log.Fatal("-connect and -sni are required")
	}
	log.SetFlags(0) // journald adds timestamps
	cfg, err := loadConfig()
	if err != nil {
		log.Fatal(err)
	}
	lc := net.ListenConfig{KeepAlive: *keepalive}
	ln, err := lc.Listen(context.Background(), "tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("bob-tls-shim listening on %s -> %s (sni=%s, hello=%s)",
		*listen, *connect, *sni, utls.HelloChrome_Auto.Str())
	for {
		c, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		go handle(c, cfg)
	}
}
