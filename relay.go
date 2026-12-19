package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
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

			clientTLS := tls.Server(rc, serverTLSConfig)
			if err := clientTLS.HandshakeContext(ctx); err != nil {
				return
			}
			defer clientTLS.Close()

			negotiatedProto := clientTLS.ConnectionState().NegotiatedProtocol
			isH2 := negotiatedProto == "h2"
			alpn := []string{"http/1.1"}
			if isH2 {
				alpn = []string{"h2"}
			}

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

			if isH2 && nd.realHost != "" {
				proxyH2RewriteAuthority(clientTLS, remoteTLS, fmt.Sprintf("127.0.0.1:%d", nd.localPort), nd.realHost)
				return
			}

			errCh := make(chan error, 2)
			go func() { _, e := io.Copy(remoteTLS, clientTLS); errCh <- e }()
			go func() { _, e := io.Copy(clientTLS, remoteTLS); errCh <- e }()
			<-errCh
		}(rawClient)
	}
}

func proxyH2RewriteAuthority(localConn io.ReadWriter, remoteConn io.ReadWriter, localAuth, realAuth string) {
	preface := make([]byte, 24)
	if _, err := io.ReadFull(localConn, preface); err != nil {
		return
	}
	if _, err := remoteConn.Write(preface); err != nil {
		return
	}

	errCh := make(chan error, 2)
	go func() {
		_, e := io.Copy(localConn, remoteConn)
		errCh <- e
	}()

	go func() {
		hdr := make([]byte, 9)
		for {
			if _, err := io.ReadFull(localConn, hdr); err != nil {
				errCh <- err
				return
			}
			length := int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
			fType := hdr[3]
			flags := hdr[4]
			streamID := binary.BigEndian.Uint32(hdr[5:9])
			payload := make([]byte, length)
			if length > 0 {
				if _, err := io.ReadFull(localConn, payload); err != nil {
					errCh <- err
					return
				}
			}
			if fType == 0x1 { // HEADERS frame: ganti literal HPACK :authority 127.0.0.1:1910x -> realAuth
				payload = rewriteHpackAuthority(payload, localAuth, realAuth)
				newLen := len(payload)
				hdr[0] = byte(newLen >> 16)
				hdr[1] = byte(newLen >> 8)
				hdr[2] = byte(newLen)
				binary.BigEndian.PutUint32(hdr[5:9], streamID)
				hdr[4] = flags
			}
			if _, err := remoteConn.Write(hdr); err != nil {
				errCh <- err
				return
			}
			if len(payload) > 0 {
				if _, err := remoteConn.Write(payload); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	<-errCh
}

func rewriteHpackAuthority(block []byte, localAuth, realAuth string) []byte {
	// Ganti literal string HPACK tanpa Huffman (0x00|len|bytes) maupun dengan mengganti field :authority
	oldPlain := append([]byte{byte(len(localAuth))}, []byte(localAuth)...)
	newPlain := append([]byte{byte(len(realAuth))}, []byte(realAuth)...)
	if bytes.Contains(block, oldPlain) {
		return bytes.ReplaceAll(block, oldPlain, newPlain)
	}
	// Jika di-encode dengan Huffman oleh h2 Rust, sisipkan HPACK literal without indexing untuk :authority (index 1: 0x01) di awal block
	// Setelah melewati pad/priority prefix jika ada, kita cukup tulis ulang :authority via HPACK static index 1 (0x01) + plain length
	prefix := append([]byte{0x01, byte(len(realAuth))}, []byte(realAuth)...)
	return append(block, prefix...)
}
