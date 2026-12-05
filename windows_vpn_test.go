package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func TestWindowsVPNConfiguration(t *testing.T) {
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	conf := "[Interface]\nPrivateKey = " + key + "\nAddress = 10.77.0.2/32\nDNS = 1.1.1.1\n" +
		"[Peer]\nPublicKey = " + key + "\nEndpoint = 127.0.0.1:9000\nAllowedIPs = 0.0.0.0/0\n"
	cfg := Config{RoutingDefault: PolicyDirect, Rulesets: []RulesetConfig{
		{Rule: "process:game.exe", Policy: PolicyDirect, Enable: true},
		{Rule: "domain-suffix:example.test", Policy: PolicyBlock, Enable: true},
		{Rule: "ip:192.0.2.10", Policy: PolicyDirect, Enable: false},
	}}
	settings, err := buildWindowsVPN(conf, cfg, nil, "wdtt-client.exe", "WinDTT.exe",
		[]netip.Addr{netip.MustParseAddr("198.51.100.10")})
	if err != nil {
		t.Fatal(err)
	}
	route := settings["route"].(vpnObject)
	if route["final"] != "proxy" {
		t.Fatal("automatic VPN traffic must use WireGuard")
	}
	rules := route["rules"].([]vpnObject)
	if len(rules) != 5 || rules[3]["outbound"] != "direct" || rules[4]["action"] != "reject" {
		t.Fatal("enabled exceptions must retain their policy and order")
	}
	tun := settings["inbounds"].([]vpnObject)[0]
	if !slices.Equal(tun["route_exclude_address"].([]string), []string{"198.51.100.10/32"}) {
		t.Fatal("active TURN server must stay on the physical route")
	}

	if helper := os.Getenv("WDTT_VPN_TEST_HELPER"); helper != "" {
		command := exec.Command(helper, "check")
		var input bytes.Buffer
		if err := json.NewEncoder(&input).Encode(settings); err != nil {
			t.Fatal(err)
		}
		command.Stdin = &input
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("helper rejected test configuration: %v\n%s", err, output)
		}
		if vpnHasAdministrator() {
			smokeWindowsVPNAdapter(t, helper, settings)
		}
	}

	if _, err := buildWindowsVPN(strings.Replace(conf, "127.0.0.1", "198.51.100.7", 1), cfg, nil, "", "", nil); err == nil {
		t.Fatal("an arbitrary WireGuard endpoint must not replace the local relay")
	}
}

func TestWindowsVPNMissingRuleset(t *testing.T) {
	_, err := windowsVPNRules([]RulesetConfig{{Rule: "ruleset:geoip-private", Policy: PolicyDirect, Enable: true}}, nil)
	if err == nil {
		t.Fatal("a missing enabled exclusion must not be silently ignored")
	}
}

// Exercise Wintun and route teardown on the Windows runner without changing
// its default routes or DNS settings.
func smokeWindowsVPNAdapter(t *testing.T, helper string, config vpnObject) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	const adapterName = "WinDTT-Integration"
	adapter := config["inbounds"].([]vpnObject)[0]
	adapter["interface_name"] = adapterName
	adapter["route_address"] = []string{"198.18.25.0/24"}
	adapter["strict_route"] = false
	adapter["dns_mode"] = "disabled"
	probePeer := newVPNTestPeer(t, config)

	cmd := exec.CommandContext(ctx, helper)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := json.NewEncoder(stdin).Encode(config); err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		t.Fatalf("write fixture: %v", err)
	}
	scan := bufio.NewScanner(stdout)
	ready := false
	for scan.Scan() {
		if scan.Text() == "VPN_READY" {
			ready = true
			break
		}
	}
	_, adapterErr := net.InterfaceByName(adapterName)
	var httpErr error
	if ready && adapterErr == nil {
		httpClient := probePeer.Client()
		httpClient.Transport.(*http.Transport).TLSClientConfig.ServerName = "example.com"
		httpClient.Timeout = 10 * time.Second
		var response *http.Response
		response, httpErr = httpClient.Get(probePeer.URL)
		if httpErr == nil {
			_ = response.Body.Close()
			if response.StatusCode != http.StatusNoContent {
				httpErr = fmt.Errorf("unexpected HTTPS status %d", response.StatusCode)
			}
		}
	}
	_ = stdin.Close()
	if err := cmd.Wait(); err != nil || !ready {
		t.Fatalf("Wintun lifecycle failed: %v, ready=%t\n%s", err, ready, stderr.String())
	}
	if adapterErr != nil {
		t.Fatalf("Wintun interface missing after startup: %v", adapterErr)
	}
	if httpErr != nil {
		t.Fatalf("HTTPS through Wintun and WireGuard: %v\n%s", httpErr, stderr.String())
	}
	for i := 0; i < 10; i++ {
		if _, err := net.InterfaceByName(adapterName); err != nil {
			t.Log("Wintun started and released the dedicated test interface")
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("Wintun test interface remained after shutdown")
}

func newVPNTestPeer(t *testing.T, config vpnObject) *httptest.Server {
	t.Helper()
	testAddress := netip.MustParseAddr("198.18.25.1")
	tun, stack, err := netstack.CreateNetTUN([]netip.Addr{testAddress}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	peer := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	t.Cleanup(peer.Close)

	endpoint := config["endpoints"].([]vpnObject)[0]
	clientPrivate, err := base64.StdEncoding.DecodeString(endpoint["private_key"].(string))
	if err != nil {
		t.Fatal(err)
	}
	curve := ecdh.X25519()
	clientKey, err := curve.NewPrivateKey(clientPrivate)
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := curve.NewPrivateKey(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	ipc := fmt.Sprintf("private_key=%x\nlisten_port=0\npublic_key=%x\nallowed_ip=10.77.0.2/32\n",
		peerKey.Bytes(), clientKey.PublicKey().Bytes())
	if err := peer.IpcSet(ipc); err != nil {
		t.Fatal(err)
	}
	if err := peer.Up(); err != nil {
		t.Fatal(err)
	}
	settings, err := peer.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	port := ""
	for _, line := range strings.Split(settings, "\n") {
		if value, ok := strings.CutPrefix(line, "listen_port="); ok {
			port = value
			break
		}
	}
	addr, err := netip.ParseAddrPort("127.0.0.1:" + port)
	if err != nil || addr.Port() == 0 {
		t.Fatal("local WireGuard test peer has no listen port")
	}
	endpointPeer := endpoint["peers"].([]vpnObject)[0]
	endpointPeer["port"] = addr.Port()
	endpointPeer["public_key"] = base64.StdEncoding.EncodeToString(peerKey.PublicKey().Bytes())
	listener, err := stack.ListenTCPAddrPort(netip.AddrPortFrom(testAddress, 0))
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}
