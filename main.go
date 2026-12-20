package main

import (
	"context"
	_ "embed"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

//go:embed embed/meow-linux-arm64
var embeddedMeow []byte

//go:embed embed/onering-engine-arm64
var embeddedEngine []byte

type oneringOutbound struct {
	tag       string
	localPort int
	proto     string
	server    string
	port      int
	uuid      string
	password  string
	alterId   int
	security  string
	realHost  string
	bugHost   string
	network   string
	path      string
	hostHdr   string
	service   string
	mode      string
}

func createMemFD(name string, data []byte) (*os.File, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return nil, err
	}
	fd, _, errno := syscall.Syscall(279, uintptr(unsafe.Pointer(namePtr)), 0, 0)
	if errno != 0 {
		return nil, errno
	}
	f := os.NewFile(fd, name)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func main() {
	_ = os.Setenv("GOMEMLIMIT", "24MiB")
	_ = os.Setenv("GOGC", "30")

	isTest := false
	for _, a := range os.Args[1:] {
		if a == "-t" || a == "--test" {
			isTest = true
			break
		}
	}

	meowFile, err := createMemFD("meow-core", embeddedMeow)
	if err != nil {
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

	var engCmd *exec.Cmd
	var engFile *os.File

	if cfgIdx != -1 {
		origCfgPath := args[cfgIdx]
		if rawYaml, err := os.ReadFile(origCfgPath); err == nil {
			patchedYaml, nodes := buildStandaloneConfig(string(rawYaml))
			if len(nodes) > 0 {
				pid := os.Getpid()
				patchedCfgPath := fmt.Sprintf("/tmp/.meow-cfg-%d.yaml", pid)
				engCfgPath := fmt.Sprintf("/tmp/.meow-eng-%d.json", pid)
				_ = os.WriteFile(patchedCfgPath, []byte(patchedYaml), 0600)
				_ = os.WriteFile(engCfgPath, buildEngineJSON(nodes), 0600)
				defer os.Remove(patchedCfgPath)
				defer os.Remove(engCfgPath)
				args[cfgIdx] = patchedCfgPath

				if !isTest {
					engFile, err = createMemFD("onering-eng", embeddedEngine)
					if err == nil {
						engCmd = exec.CommandContext(ctx, "/proc/self/fd/3", "run", "-c", engCfgPath)
						engCmd.ExtraFiles = []*os.File{engFile}
						engCmd.Env = append(os.Environ(), "GOMEMLIMIT=32MiB", "GOGC=30")
						engCmd.Stdout = os.Stdout
						engCmd.Stderr = os.Stderr
						_ = engCmd.Start()
						_ = engFile.Close()
						time.Sleep(250 * time.Millisecond)
					}
				}

				go func(p1, p2 string) {
					time.Sleep(3 * time.Second)
					_ = os.Remove(p1)
					_ = os.Remove(p2)
				}(patchedCfgPath, engCfgPath)
			}
		}
	}

	cmd := exec.Command("/proc/self/fd/3", args...)
	cmd.ExtraFiles = []*os.File{meowFile}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	signal.Ignore(syscall.SIGHUP)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		cancel()
		if engCmd != nil && engCmd.Process != nil {
			_ = engCmd.Process.Signal(sig)
		}
		if cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
		}
	}()

	if err := cmd.Start(); err != nil {
		_ = meowFile.Close()
		os.Exit(1)
	}
	_ = meowFile.Close()

	err = cmd.Wait()
	if engCmd != nil && engCmd.Process != nil {
		_ = engCmd.Process.Kill()
	}
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			os.Exit(exitErr.ExitCode())
		}
		os.Exit(1)
	}
}

func resolveDirectIPv4(host string) string {
	if ip := net.ParseIP(host); ip != nil {
		return host
	}
	d := &net.Dialer{
		Timeout: 5 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				_ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, 666)
			})
		},
	}
	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return d.DialContext(ctx, "udp", "1.1.1.1:53")
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if ips, err := r.LookupIP(ctx, "ip4", host); err == nil && len(ips) > 0 {
		return ips[0].String()
	}
	return host
}

func extractField(body, key string) string {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(key) + `:\s*["']?([^"'\r\n]+)["']?`)
	if m := re.FindStringSubmatch(body); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func buildStandaloneConfig(yamlText string) (string, []oneringOutbound) {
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

	var nodes []oneringOutbound
	basePort := 19101

	for i := len(blocks) - 1; i >= 0; i-- {
		b := blocks[i]
		body := strings.Join(b.raw, "\n")
		sni := extractField(body, "servername")
		if sni == "" {
			sni = extractField(body, "sni")
		}
		if !strings.HasPrefix(strings.ToLower(sni), "onering:") {
			continue
		}
		cleanSNI := regexp.MustCompile(`(?i):desync$`).ReplaceAllString(sni, "")
		parts := strings.Split(cleanSNI, ":")
		realHost, bugHost := "", ""
		if len(parts) >= 3 {
			realHost = parts[1]
			bugHost = parts[2]
		}
		srv := extractField(body, "server")
		if srv == "" {
			srv = bugHost
		}
		srv = resolveDirectIPv4(srv)

		prt := 443
		if p, err := strconv.Atoi(extractField(body, "port")); err == nil && p > 0 {
			prt = p
		}
		proto := strings.ToLower(extractField(body, "type"))
		if proto == "" {
			proto = "vless"
		}
		netw := strings.ToLower(extractField(body, "network"))
		if netw == "" {
			netw = "ws"
		}
		if strings.Contains(body, "v2ray-http-upgrade: true") {
			netw = "httpupgrade"
		}
		path := extractField(body, "path")
		if path == "" {
			path = "/"
		}
		hostHdr := extractField(body, "Host")
		if hostHdr == "" {
			hostHdr = extractField(body, "host")
		}
		if hostHdr == "" {
			hostHdr = realHost
		}
		svc := extractField(body, "grpc-service-name")
		mode := extractField(body, "mode")
		if mode == "" {
			mode = "auto"
		}
		aid, _ := strconv.Atoi(extractField(body, "alterId"))
		sec := extractField(body, "cipher")
		if sec == "" {
			sec = "auto"
		}

		lp := basePort
		basePort++
		nodes = append(nodes, oneringOutbound{
			tag:       fmt.Sprintf("out-%d", lp),
			localPort: lp,
			proto:     proto,
			server:    srv,
			port:      prt,
			uuid:      extractField(body, "uuid"),
			password:  extractField(body, "password"),
			alterId:   aid,
			security:  sec,
			realHost:  realHost,
			bugHost:   bugHost,
			network:   netw,
			path:      path,
			hostHdr:   hostHdr,
			service:   svc,
			mode:      mode,
		})

		patchedBlock := []string{
			fmt.Sprintf("  - name: \"%s\"", b.name),
			"    type: socks5",
			"    server: 127.0.0.1",
			fmt.Sprintf("    port: %d", lp),
			"    udp: true",
		}
		head := append([]string{}, lines[:b.start]...)
		tail := append([]string{}, lines[b.end+1:]...)
		lines = append(append(head, patchedBlock...), tail...)
	}

	return strings.Join(lines, "\n"), nodes
}
