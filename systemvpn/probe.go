package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

const probeHost = "cp.cloudflare.com"

func probeWindowsInternet(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", probeHost)
	if err != nil || len(addresses) == 0 {
		return "VPN_PROBE_DNS"
	}

	target := net.JoinHostPort(addresses[0].String(), "443")
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", target)
	if err != nil {
		return "VPN_PROBE_TCP"
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	secure := tls.Client(conn, &tls.Config{ServerName: probeHost, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		return "VPN_PROBE_TLS"
	}
	req, err := http.NewRequest(http.MethodGet, "https://"+probeHost+"/generate_204", nil)
	if err != nil || req.Write(secure) != nil {
		return "VPN_PROBE_HTTP"
	}
	resp, err := http.ReadResponse(bufio.NewReader(secure), req)
	if err != nil {
		return "VPN_PROBE_HTTP"
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return "VPN_PROBE_OK"
	}
	return "VPN_PROBE_HTTP"
}
