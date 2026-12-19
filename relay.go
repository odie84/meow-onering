package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

func generateLocalCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "meow-onering.local"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"*"},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

func newDirectDialer() *net.Dialer {
	return &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 666)
			})
		},
	}
}

func resolveDirectIPv4(ctx context.Context, host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return host
	}
	d := newDirectDialer()
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			conn, err := d.DialContext(ctx, "udp", "1.1.1.1:53")
			if err != nil {
				return d.DialContext(ctx, "udp", "8.8.8.8:53")
			}
			return conn, nil
		},
	}
	qCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if ips, err := resolver.LookupIP(qCtx, "ip4", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	return host
}

func startTransparentSniRelay(ctx context.Context, nd relayNode) {
	cert, err := generateLocalCert()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[meow-onering] cert error: %v\n", err)
		return
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", nd.localPort))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[meow-onering] listen %d error: %v\n", nd.localPort, err)
		return
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	serverTLSConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	dialer := newDirectDialer()

	for {
		rawClient, err := ln.Accept()
		if err != nil {
			return
		}
		go func(rc net.Conn) {
			defer rc.Close()

			// 1. Terima handshake TLS 1.3 dari meow-core-bin (ALPN h2 untuk gRPC, http/1.1 untuk WS)
			clientTLS := tls.Server(rc, serverTLSConfig)
			if err := clientTLS.HandshakeContext(ctx); err != nil {
				return
			}
			defer clientTLS.Close()

			negotiatedProto := clientTLS.ConnectionState().NegotiatedProtocol
			alpn := []string{"http/1.1"}
			if negotiatedProto == "h2" {
				alpn = []string{"h2"}
			}

			// 2. Buka koneksi TLS 1.3 baru ke server bugHost dengan SNI = bugHost & ALPN yang sama
			dialHost := resolveDirectIPv4(ctx, nd.server)
			targetAddr := net.JoinHostPort(dialHost, strconv.Itoa(nd.port))

			rawRemote, err := dialer.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[meow-onering] dial %s (%s) error: %v\n", nd.server, targetAddr, err)
				return
			}
			defer rawRemote.Close()

			remoteTLS := tls.Client(rawRemote, &tls.Config{
				ServerName:         nd.bugHost,
				InsecureSkipVerify: true,
				NextProtos:         alpn,
			})
			if err := remoteTLS.HandshakeContext(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "[meow-onering] upstream TLS %s error: %v\n", nd.bugHost, err)
				return
			}
			defer remoteTLS.Close()

			// 3. Teruskan stream HTTP/2 gRPC (:authority: realHost) atau WS (Host: realHost) dua arah
			errCh := make(chan error, 2)
			go func() { _, e := io.Copy(remoteTLS, clientTLS); errCh <- e }()
			go func() { _, e := io.Copy(clientTLS, remoteTLS); errCh <- e }()
			<-errCh
		}(rawClient)
	}
}
