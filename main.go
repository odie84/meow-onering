package main

import (
	"context"
	_ "embed"
	"fmt"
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
	isTest := false
	for _, a := range os.Args[1:] {
		if a == "-t" || a == "--test" {
			isTest = true
			break
		}
	}

	runDir := "/etc/xbox/run"
	if _, err := os.Stat(runDir); err != nil {
		runDir = os.TempDir()
	}

	meowBin := filepath.Join(runDir, "meow-core-bin")
	if !isTest {
		if err := os.WriteFile(meowBin, embeddedMeow, 0755); err != nil {
			fmt.Fprintf(os.Stderr, "extract error: %v\n", err)
			os.Exit(1)
		}
	} else {
		if _, err := os.Stat(meowBin); err != nil {
			if err := os.WriteFile(meowBin, embeddedMeow, 0755); err != nil {
				fmt.Fprintf(os.Stderr, "extract error: %v\n", err)
				os.Exit(1)
			}
		}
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
				patchedCfgPath := filepath.Join(runDir, "meow-patched.yaml")
				if err := os.WriteFile(patchedCfgPath, []byte(patchedYaml), 0600); err == nil {
					args[cfgIdx] = patchedCfgPath
					if !isTest {
						for _, nd := range nodes {
							go startOneringRelay(ctx, nd)
						}
						time.Sleep(150 * time.Millisecond)
					}
				}
			}
		}
	}

	cmd := exec.Command(meowBin, args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin

	signal.Ignore(syscall.SIGHUP)
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		cancel()
		if cmd.Process != nil {
			_ = cmd.Process.Signal(sig)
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
			cur = &block{start: i, end: i, raw: []string{line}}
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
		if isGRPC {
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
		} else {
			hasSkip := false
			for _, rLine := range b.raw {
				trim := strings.TrimSpace(rLine)
				switch {
				case strings.HasPrefix(trim, "server:"):
					patchedBlock = append(patchedBlock, "    server: 127.0.0.1")
				case strings.HasPrefix(trim, "port:"):
					patchedBlock = append(patchedBlock, fmt.Sprintf("    port: %d", lp))
				case strings.HasPrefix(trim, "servername:"):
					patchedBlock = append(patchedBlock, fmt.Sprintf("    servername: \"%s\"", realHost))
				case strings.HasPrefix(trim, "skip-cert-verify:"):
					hasSkip = true
					patchedBlock = append(patchedBlock, "    skip-cert-verify: true")
				default:
					patchedBlock = append(patchedBlock, rLine)
				}
			}
			if !hasSkip {
				patchedBlock = append(patchedBlock, "    skip-cert-verify: true")
			}
		}

		head := append([]string{}, lines[:b.start]...)
		tail := append([]string{}, lines[b.end+1:]...)
		lines = append(append(head, patchedBlock...), tail...)
	}

	return strings.Join(lines, "\n"), nodes
}
