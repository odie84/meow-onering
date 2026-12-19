package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
)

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
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", nd.localPort))
	if err != nil {
		fmt.Fprintf(os.Stderr, "[meow-onering] listen %d error: %v\n", nd.localPort, err)
		return
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	dialer := newDirectDialer()

	for {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()

			dialHost := resolveDirectIPv4(ctx, nd.server)
			targetAddr := net.JoinHostPort(dialHost, strconv.Itoa(nd.port))

			remoteConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[meow-onering] dial %s (%s) error: %v\n", nd.server, targetAddr, err)
				return
			}
			defer remoteConn.Close()

			buf := make([]byte, 16384)
			n, err := c.Read(buf)
			if err != nil || n == 0 {
				return
			}
			firstPacket := buf[:n]
			if firstPacket[0] == 0x16 {
				if rewritten := rewriteClientHelloSNI(firstPacket, nd.bugHost); rewritten != nil {
					firstPacket = rewritten
				}
			}
			if _, err := remoteConn.Write(firstPacket); err != nil {
				return
			}

			errCh := make(chan error, 2)
			go func() { _, e := io.Copy(remoteConn, c); errCh <- e }()
			go func() { _, e := io.Copy(c, remoteConn); errCh <- e }()
			<-errCh
		}(clientConn)
	}
}

func rewriteClientHelloSNI(packet []byte, newSNI string) []byte {
	if len(packet) < 43 || newSNI == "" {
		return nil
	}
	origRecLen := int(binary.BigEndian.Uint16(packet[3:5]))
	recEnd := 5 + origRecLen
	if recEnd > len(packet) {
		return nil
	}
	record := packet[:recEnd]
	trailing := packet[recEnd:]

	pos := 5 + 4 + 2 + 32
	if pos >= len(record) {
		return nil
	}
	sessLen := int(record[pos])
	pos += 1 + sessLen
	if pos+2 > len(record) {
		return nil
	}
	csLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(record) {
		return nil
	}
	compLen := int(record[pos])
	pos += 1 + compLen
	if pos+2 > len(record) {
		return nil
	}
	extStart := pos
	extTotalLen := int(binary.BigEndian.Uint16(record[pos : pos+2]))
	pos += 2
	extEnd := pos + extTotalLen
	if extEnd > len(record) {
		return nil
	}

	var newExts bytes.Buffer
	found := false
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(record[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(record[pos+2 : pos+4]))
		if pos+4+extLen > extEnd {
			return nil
		}
		if extType == 0x0000 {
			found = true
			nameBytes := []byte(newSNI)
			listLen := 3 + len(nameBytes)
			sniExtLen := 2 + listLen
			var b [9]byte
			binary.BigEndian.PutUint16(b[0:2], 0x0000)
			binary.BigEndian.PutUint16(b[2:4], uint16(sniExtLen))
			binary.BigEndian.PutUint16(b[4:6], uint16(listLen))
			b[6] = 0x00
			binary.BigEndian.PutUint16(b[7:9], uint16(len(nameBytes)))
			newExts.Write(b[:])
			newExts.Write(nameBytes)
		} else {
			newExts.Write(record[pos : pos+4+extLen])
		}
		pos += 4 + extLen
	}
	if !found {
		return nil
	}

	var out bytes.Buffer
	out.Write(record[:extStart])
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(newExts.Len()))
	out.Write(lenBuf[:])
	out.Write(newExts.Bytes())
	out.Write(record[extEnd:])

	res := out.Bytes()
	newRecLen := len(res) - 5
	newHsLen := len(res) - 9
	binary.BigEndian.PutUint16(res[3:5], uint16(newRecLen))
	res[6] = byte(newHsLen >> 16)
	res[7] = byte(newHsLen >> 8)
	res[8] = byte(newHsLen)

	if len(trailing) > 0 {
		res = append(res, trailing...)
	}
	return res
}
