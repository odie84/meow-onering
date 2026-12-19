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

	utls "UTLS_PKG"
	"golang.org/x/net/http2/hpack"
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

			isH2 := clientTLS.ConnectionState().NegotiatedProtocol == "h2"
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

			// Gunakan uTLS Chrome fingerprint agar lolos Cloudflare WAF (mencegah 403 Forbidden)
			uConn := utls.UClient(rawRemote, &utls.Config{
				ServerName:         nd.bugHost,
				InsecureSkipVerify: true,
				NextProtos:         alpn,
			}, utls.HelloChrome_Auto)
			if err := uConn.HandshakeContext(ctx); err != nil {
				fmt.Fprintf(os.Stderr, "[meow-onering] uTLS %s error: %v\n", nd.bugHost, err)
				return
			}
			defer uConn.Close()

			if isH2 && nd.realHost != "" {
				proxyH2RewriteAuthority(clientTLS, uConn, nd.realHost)
				return
			}

			errCh := make(chan error, 2)
			go func() { _, e := io.Copy(uConn, clientTLS); errCh <- e }()
			go func() { _, e := io.Copy(clientTLS, uConn); errCh <- e }()
			<-errCh
		}(rawClient)
	}
}

func proxyH2RewriteAuthority(localConn io.ReadWriter, remoteConn io.ReadWriter, realAuth string) {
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
		dec := hpack.NewDecoder(4096, nil)
		var encBuf bytes.Buffer
		enc := hpack.NewEncoder(&encBuf)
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

			if fType == 0x1 {
				frag := payload
				padLen := 0
				if flags&0x08 != 0 && len(frag) > 0 {
					padLen = int(frag[0])
					frag = frag[1:]
				}
				if flags&0x20 != 0 && len(frag) >= 5 {
					frag = frag[5:]
				}
				if padLen > 0 && len(frag) >= padLen {
					frag = frag[:len(frag)-padLen]
				}

				fields, err := dec.DecodeFull(frag)
				if err != nil {
					fmt.Fprintf(os.Stderr, "[meow-onering] hpack decode err: %v\n", err)
				} else {
					encBuf.Reset()
					hasAuth := false
					for _, hf := range fields {
						if hf.Name == ":authority" {
							hf.Value = realAuth
							hasAuth = true
						}
						if hf.Name == "user-agent" {
							hf.Value = "grpc-go/1.65.0"
						}
						_ = enc.WriteField(hf)
					}
					if !hasAuth {
						_ = enc.WriteField(hpack.HeaderField{Name: ":authority", Value: realAuth})
					}
					payload = encBuf.Bytes()
					flags &^= (0x08 | 0x20)
					newLen := len(payload)
					hdr[0] = byte(newLen >> 16)
					hdr[1] = byte(newLen >> 8)
					hdr[2] = byte(newLen)
					hdr[4] = flags
					binary.BigEndian.PutUint32(hdr[5:9], streamID)
				}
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
