package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func startOneringRelay(ctx context.Context, nd relayNode) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", nd.localPort))
	if err != nil {
		return
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 666)
			})
		},
	}

	for {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()

			ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", nd.server)
			dialHost := nd.server
			if err == nil && len(ips) > 0 {
				dialHost = ips[0].String()
			}
			targetAddr := net.JoinHostPort(dialHost, strconv.Itoa(nd.port))

			rawConn, err := dialer.DialContext(ctx, "tcp", targetAddr)
			if err != nil {
				return
			}
			defer rawConn.Close()

			if nd.isGRPC {
				tlsConn := tls.Client(rawConn, &tls.Config{
					ServerName:         nd.bugHost,
					InsecureSkipVerify: true,
					NextProtos:         []string{"h2"},
				})
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					return
				}
				defer tlsConn.Close()
				proxyH2WithAuthority(c, tlsConn, nd.realHost)
				return
			}

			buf := make([]byte, 8192)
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
			if _, err := rawConn.Write(firstPacket); err != nil {
				return
			}

			errCh := make(chan error, 2)
			go func() { _, e := io.Copy(rawConn, c); errCh <- e }()
			go func() { _, e := io.Copy(c, rawConn); errCh <- e }()
			<-errCh
		}(clientConn)
	}
}

func proxyH2WithAuthority(localConn net.Conn, remoteConn net.Conn, realAuthority string) {
	preface := make([]byte, len(http2.ClientPreface))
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
		framer := http2.NewFramer(nil, localConn)
		var outBuf bytes.Buffer
		outFramer := http2.NewFramer(&outBuf, nil)
		dec := hpack.NewDecoder(4096, nil)
		var encBuf bytes.Buffer
		enc := hpack.NewEncoder(&encBuf)

		for {
			f, err := framer.ReadFrame()
			if err != nil {
				errCh <- err
				return
			}
			outBuf.Reset()
			switch fr := f.(type) {
			case *http2.HeadersFrame:
				fields, err := dec.DecodeFull(fr.HeaderBlockFragment())
				if err != nil {
					errCh <- err
					return
				}
				encBuf.Reset()
				for _, hf := range fields {
					if hf.Name == ":authority" && realAuthority != "" {
						hf.Value = realAuthority
					}
					_ = enc.WriteField(hf)
				}
				_ = outFramer.WriteHeaders(http2.HeadersFrameParam{
					StreamID:      fr.StreamID,
					BlockFragment: encBuf.Bytes(),
					EndStream:     fr.StreamEnded(),
					EndHeaders:    true,
					PadLength:     0,
				})
			case *http2.SettingsFrame:
				if fr.IsAck() {
					_ = outFramer.WriteSettingsAck()
				} else {
					var settings []http2.Setting
					_ = fr.ForeachSetting(func(s http2.Setting) error {
						settings = append(settings, s)
						return nil
					})
					_ = outFramer.WriteSettings(settings...)
				}
			case *http2.WindowUpdateFrame:
				_ = outFramer.WriteWindowUpdate(fr.StreamID, fr.Increment)
			case *http2.DataFrame:
				_ = outFramer.WriteData(fr.StreamID, fr.StreamEnded(), fr.Data())
			case *http2.PingFrame:
				_ = outFramer.WritePing(fr.IsAck(), fr.Data)
			case *http2.RSTStreamFrame:
				_ = outFramer.WriteRSTStream(fr.StreamID, fr.ErrCode)
			case *http2.GoAwayFrame:
				_ = outFramer.WriteGoAway(fr.LastStreamID, fr.ErrCode, fr.DebugData())
			default:
				hdr := fr.Header()
				_ = outFramer.WriteRawFrame(hdr.Type, hdr.Flags, hdr.StreamID, nil)
			}
			if outBuf.Len() > 0 {
				if _, err := remoteConn.Write(outBuf.Bytes()); err != nil {
					errCh <- err
					return
				}
			}
		}
	}()

	<-errCh
}

func rewriteClientHelloSNI(record []byte, newSNI string) []byte {
	if len(record) < 43 || newSNI == "" {
		return nil
	}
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
	recLen := len(res) - 5
	hsLen := len(res) - 9
	binary.BigEndian.PutUint16(res[3:5], uint16(recLen))
	res[6] = byte(hsLen >> 16)
	res[7] = byte(hsLen >> 8)
	res[8] = byte(hsLen)
	return res
}
