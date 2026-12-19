package main

import (
	"bytes"
	"context"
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
		_ = os.WriteFile(meowBin, embeddedMeow, 0755)
	} else {
		if _, err := os.Stat(meowBin); err != nil {
			_ = os.WriteFile(meowBin, embeddedMeow, 0755)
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
							go startTransparentSniRelay(ctx, nd)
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

	// Abaikan SIGHUP agar tidak mati saat shell/nohup keluar; hanya teruskan SIGINT & SIGTERM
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
