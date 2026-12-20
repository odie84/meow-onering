package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

func buildEngineJSON(nodes []oneringOutbound) []byte {
	var inbounds []map[string]interface{}
	var outbounds []map[string]interface{}
	var rules []map[string]interface{}

	for _, n := range nodes {
		inTag := fmt.Sprintf("in-%d", n.localPort)
		inbounds = append(inbounds, map[string]interface{}{
			"tag":      inTag,
			"listen":   "127.0.0.1",
			"port":     n.localPort,
			"protocol": "socks",
			"settings": map[string]interface{}{"udp": true},
		})

		if n.network == "ws" && (strings.Contains(strings.ToLower(n.path), "hu") || strings.Contains(strings.ToLower(n.path), "httpupgrade")) {
			n.network = "httpupgrade"
		}

		alpn := []string{"http/1.1"}
		if n.network == "grpc" || n.network == "xhttp" || n.network == "splithttp" {
			alpn = []string{"h2"}
		}

		stream := map[string]interface{}{
			"network":  n.network,
			"security": "tls",
			"tlsSettings": map[string]interface{}{
				"serverName":           fmt.Sprintf("onering:%s:%s", n.realHost, n.bugHost),
				"verifyPeerCertByName": fmt.Sprintf("%s,%s", n.realHost, n.bugHost),
				"fingerprint":          "chrome",
				"alpn":                 alpn,
			},
			"sockopt": map[string]interface{}{
				"mark": 666,
			},
		}

		switch n.network {
		case "ws":
			stream["wsSettings"] = map[string]interface{}{
				"path": n.path,
				"host": n.hostHdr,
			}
		case "httpupgrade":
			stream["httpupgradeSettings"] = map[string]interface{}{
				"path": n.path,
				"host": n.hostHdr,
			}
		case "xhttp", "splithttp":
			stream["network"] = "xhttp"
			stream["xhttpSettings"] = map[string]interface{}{
				"path": n.path,
				"host": n.hostHdr,
				"mode": n.mode,
			}
		case "grpc":
			stream["grpcSettings"] = map[string]interface{}{
				"serviceName": n.service,
			}
		}

		var settings map[string]interface{}
		switch n.proto {
		case "vmess":
			settings = map[string]interface{}{
				"vnext": []map[string]interface{}{{
					"address": n.server,
					"port":    n.port,
					"users": []map[string]interface{}{{
						"id":       n.uuid,
						"alterId":  n.alterId,
						"security": n.security,
					}},
				}},
			}
		case "trojan":
			settings = map[string]interface{}{
				"servers": []map[string]interface{}{{
					"address":  n.server,
					"port":     n.port,
					"password": n.password,
				}},
			}
		default:
			settings = map[string]interface{}{
				"vnext": []map[string]interface{}{{
					"address": n.server,
					"port":    n.port,
					"users": []map[string]interface{}{{
						"id":         n.uuid,
						"encryption": "none",
					}},
				}},
			}
		}

		outbounds = append(outbounds, map[string]interface{}{
			"tag":            n.tag,
			"protocol":       n.proto,
			"domainStrategy": "UseIPv4",
			"settings":       settings,
			"streamSettings": stream,
		})

		rules = append(rules, map[string]interface{}{
			"type":        "field",
			"inboundTag":  []string{inTag},
			"outboundTag": n.tag,
		})
	}

	outbounds = append(outbounds, map[string]interface{}{
		"tag":      "direct-dns",
		"protocol": "freedom",
		"streamSettings": map[string]interface{}{
			"sockopt": map[string]interface{}{"mark": 666},
		},
	})

	cfg := map[string]interface{}{
		"log": map[string]string{"loglevel": "warning"},
		"dns": map[string]interface{}{
			"queryStrategy": "UseIPv4",
			"servers": []map[string]interface{}{{
				"address": "1.1.1.1",
				"port":    53,
				"sockopt": map[string]interface{}{"mark": 666},
			}},
		},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing": map[string]interface{}{
			"domainStrategy": "AsIs",
			"rules": append([]map[string]interface{}{{
				"type":        "field",
				"port":        "53",
				"outboundTag": "direct-dns",
			}}, rules...),
		},
	}

	b, _ := json.MarshalIndent(cfg, "", "  ")
	return b
}
