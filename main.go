package main

import (
	"bytes"
	"context"
	"crypto/tls"
	_ "embed"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed embed/meow-linux-arm64
var embeddedMeow []byte

type relayNode struct {
	localPort int
	server    string
	port      int
	realHost  string
	bugHost   string
	isGRPC    bool
}

func main() {
	tmpDir, err := os.MkdirTemp("", "meow-onering-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "meow-onering init error: %v\n", err)
		os.Exit(1)
	}
	defer os.RemoveAll(tmpDir)

	meowBin := filepath.Join(tmpDir, "meow-core")
	if err := os.WriteFile(meowBin, embeddedMeow, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "extract error: %v\n", err)
		os.Exit(1)
	}

	args := append([]string{}, os.Args[1:]...)
	cfgIdx := -1
	for i := 0; i < len(args); i++ {
		if (args[i] == "-f" || args[i] == "--config") && i+1 < len(args) {
			cfgIdx = i + 1
			break
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if cfgIdx != -1 {
		origCfgPath := args[cfgIdx]
		if rawYaml, err := os.ReadFile(origCfgPath); err == nil {
			patchedYaml, nodes := rewriteOneringNodes(string(rawYaml))
			if len(nodes) > 0 {
				patchedCfgPath := filepath.Join(tmpDir, "config.patched.yaml")
				if err := os.WriteFile(patchedCfgPath, []byte(patchedYaml), 0600); err == nil {
					args[cfgIdx] = patchedCfgPath
					for _, nd := range nodes {
						go startSniRelay(ctx, nd)
					}
					time.Sleep(100 * time.Millisecond)
				}
			}
		}
	}

	cmd := exec.CommandContext(ctx, meowBin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	go func() {
		<-sigCh
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Signal(syscall.SIGTERM)
		}
	}()

	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}

func rewriteOneringNodes(yamlText string) (string, []relayNode) {
	if !strings.Contains(yamlText, "onering:") {
		return yamlText, nil
	}
	lines := strings.Split(yamlText, "\n")
	inProxies := false
	type block struct {
		name  string
		start int
		end   int
		raw   []string
	}
	var blocks []block
	var cur *block

	reName := regexp.MustCompile(`^\s*-\s*name:\s*["']?([^"'\r\n]+)["']?`)
	reTop := regexp.MustCompile(`^[a-zA-Z0-9_-]+:\s*`)

	for i, line := range lines {
		if strings.TrimSpace(line) == "proxies:" {
			inProxies = true
			continue
		}
		if inProxies && reTop.MatchString(line) {
			if cur != nil {
				blocks = append(blocks, *cur)
				cur = nil
			}
			inProxies = false
			continue
		}
		if !inProxies {
			continue
		}
		if m := reName.FindStringSubmatch(line); m != nil {
			if cur != nil {
				blocks = append(blocks, *cur)
			}
			cur = &block{name: strings.TrimSpace(m[1]), start: i, end: i, raw: []string{line}}
		} else if cur != nil {
			cur.end = i
			cur.raw = append(cur.raw, line)
		}
	}
	if cur != nil {
		blocks = append(blocks, *cur)
	}

	reSNI := regexp.MustCompile(`(?i)servername:\s*["']?(onering:[^"'\s\r\n]+)["']?`)
	reSrv := regexp.MustCompile(`server:\s*["']?([^"'\s\r\n]+)["']?`)
	rePort := regexp.MustCompile(`port:\s*(\d+)`)
	reNet := regexp.MustCompile(`network:\s*["']?([^"'\s\r\n]+)["']?`)

	var nodes []relayNode
	basePort := 19101

	for i := len(blocks) - 1; i >= 0; i-- {
		b := blocks[i]
		body := strings.Join(b.raw, "\n")
		sm := reSNI.FindStringSubmatch(body)
		if sm == nil {
			continue
		}
		cleanSNI := regexp.MustCompile(`(?i):desync$`).ReplaceAllString(sm[1], "")
		sniParts := strings.Split(cleanSNI, ":")
		realHost := ""
		bugHost := ""
		if len(sniParts) >= 3 {
			realHost = sniParts[1]
			bugHost = sniParts[2]
		}
		srv := bugHost
		if m := reSrv.FindStringSubmatch(body); m != nil {
			srv = m[1]
		}
		prt := 443
		if m := rePort.FindStringSubmatch(body); m != nil {
			if v, err := strconv.Atoi(m[1]); err == nil {
				prt = v
			}
		}
		isGRPC := false
		if m := reNet.FindStringSubmatch(body); m != nil && strings.EqualFold(m[1], "grpc") {
			isGRPC = true
		}

		lp := basePort
		basePort++
		nodes = append(nodes, relayNode{
			localPort: lp,
			server:    srv,
			port:      prt,
			realHost:  realHost,
			bugHost:   bugHost,
			isGRPC:    isGRPC,
		})

		var patchedBlock []string
		for _, rLine := range b.raw {
			trim := strings.TrimSpace(rLine)
			switch {
			case strings.HasPrefix(trim, "server:"):
				patchedBlock = append(patchedBlock, "    server: 127.0.0.1")
			case strings.HasPrefix(trim, "port:"):
				patchedBlock = append(patchedBlock, fmt.Sprintf("    port: %d", lp))
			case strings.HasPrefix(trim, "tls:"):
				patchedBlock = append(patchedBlock, "    tls: false")
			case strings.HasPrefix(trim, "servername:"), strings.HasPrefix(trim, "skip-cert-verify:"), strings.HasPrefix(trim, "client-fingerprint:"), strings.HasPrefix(trim, "alpn:"):
				continue
			default:
				patchedBlock = append(patchedBlock, rLine)
			}
		}
		head := append([]string{}, lines[:b.start]...)
		tail := append([]string{}, lines[b.end+1:]...)
		lines = append(append(head, patchedBlock...), tail...)
	}

	return strings.Join(lines, "\n"), nodes
}

func startSniRelay(ctx context.Context, nd relayNode) {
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

	alpn := []string{"http/1.1"}
	if nd.isGRPC {
		alpn = []string{"h2"}
	}

	for {
		clientConn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()

			// Resolusi IPv4 target agar tidak terkena IPv6 unreachable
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

			spoofConn := &sniSpoofConn{Conn: rawConn, fakeSNI: nd.bugHost}
			tlsConn := tls.Client(spoofConn, &tls.Config{
				ServerName:         nd.realHost,
				InsecureSkipVerify: true,
				NextProtos:         alpn,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				return
			}
			defer tlsConn.Close()

			var reader io.Reader = c
			if nd.isGRPC && nd.realHost != "" {
				reader = &h2AuthorityRewriter{
					r:         c,
					localAuth: fmt.Sprintf("127.0.0.1:%d", nd.localPort),
					realAuth:  nd.realHost,
				}
			}

			errCh := make(chan error, 2)
			go func() { _, e := io.Copy(tlsConn, reader); errCh <- e }()
			go func() { _, e := io.Copy(c, tlsConn); errCh <- e }()
			<-errCh
		}(clientConn)
	}
}

type h2AuthorityRewriter struct {
	r         io.Reader
	localAuth string
	realAuth  string
}

func (h *h2AuthorityRewriter) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if n > 0 && h.localAuth != "" && h.realAuth != "" {
		// Jika frame HTTP/2 literal memuat authority 127.0.0.1:1910x tanpa kompresi Huffman, ganti ke realHost
		oldB := []byte(h.localAuth)
		newB := []byte(h.realAuth)
		if len(oldB) == len(newB) && bytes.Contains(p[:n], oldB) {
			replaced := bytes.ReplaceAll(p[:n], oldB, newB)
			copy(p[:n], replaced)
		}
	}
	return n, err
}

type sniSpoofConn struct {
	net.Conn
	fakeSNI string
	done    bool
}

func (s *sniSpoofConn) Write(p []byte) (int, error) {
	if !s.done && len(p) > 5 && p[0] == 0x16 && p[5] == 0x01 {
		s.done = true
		if rewritten := rewriteClientHelloSNI(p, s.fakeSNI); rewritten != nil {
			if _, err := s.Conn.Write(rewritten); err != nil {
				return 0, err
			}
			return len(p), nil
		}
	}
	return s.Conn.Write(p)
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
