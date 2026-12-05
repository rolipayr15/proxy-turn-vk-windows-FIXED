package main

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

const windowsVPNAdapterName = "WinDTT"

type vpnObject = map[string]any

func buildWindowsVPN(conf string, cfg Config, manager *RulesetManager, clientExe, appExe string, relayIPs []netip.Addr) (vpnObject, error) {
	wg, err := parseWGConf(conf)
	if err != nil {
		return nil, err
	}
	keys := make(map[string]string)
	var allowed []string
	for _, line := range strings.Split(wg.ipc, "\n") {
		if key, val, ok := strings.Cut(line, "="); ok {
			keys[key] = val
			if key == "allowed_ip" {
				allowed = append(allowed, val)
			}
		}
	}
	encodeKey := func(k string) string {
		b, err := hex.DecodeString(keys[k])
		if err != nil || len(b) != 32 {
			return ""
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	privateKey, publicKey := encodeKey("private_key"), encodeKey("public_key")
	host, portText, err := net.SplitHostPort(keys["endpoint"])
	port, portErr := strconv.ParseUint(portText, 10, 16)
	if err != nil || portErr != nil || port == 0 || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() ||
		privateKey == "" || publicKey == "" || len(allowed) == 0 {
		return nil, fmt.Errorf("некорректный локальный конфиг WireGuard")
	}
	addresses := make([]string, 0, len(wg.addresses))
	for _, addr := range wg.addresses {
		addresses = append(addresses, netip.PrefixFrom(addr, addr.BitLen()).String())
	}
	if dns := ParseDNSOverride(cfg.DNS); len(dns) > 0 {
		wg.dns = dns
	}
	servers := make([]vpnObject, 0, len(wg.dns))
	for i, addr := range wg.dns {
		servers = append(servers, vpnObject{"type": "udp", "tag": fmt.Sprintf("dns-%d", i), "server": addr.String(), "detour": "proxy"})
	}
	keepalive, _ := strconv.ParseUint(keys["persistent_keepalive_interval"], 10, 16)
	endpoint := vpnObject{
		"type": "wireguard", "tag": "proxy", "mtu": wg.mtu, "address": addresses, "private_key": privateKey,
		"peers": []vpnObject{{"address": host, "port": port, "public_key": publicKey, "allowed_ips": allowed,
			"persistent_keepalive_interval": keepalive}},
	}
	if net.ParseIP(host).To4() != nil {
		endpoint["inet4_bind_address"] = "127.0.0.1"
	} else {
		endpoint["inet6_bind_address"] = "::1"
	}

	rules := []vpnObject{
		{"process_path": []string{clientExe, appExe}, "action": "route", "outbound": "direct"},
		{"action": "sniff"},
		{"protocol": "dns", "action": "hijack-dns"},
	}
	userRules, err := windowsVPNRules(cfg.Rulesets, manager)
	if err != nil {
		return nil, err
	}
	rules = append(rules, userRules...)
	adapter := vpnObject{
		"type": "tun", "tag": "win-tun", "interface_name": windowsVPNAdapterName, "mtu": wg.mtu,
		"address":    []string{"172.31.255.1/30", "fdc4:7d54:23a9::1/126"},
		"auto_route": true, "strict_route": true, "stack": "mixed",
	}
	if len(relayIPs) > 0 {
		var exclude []string
		for _, addr := range relayIPs {
			addr = addr.Unmap()
			exclude = append(exclude, netip.PrefixFrom(addr, addr.BitLen()).String())
		}
		adapter["route_exclude_address"] = exclude
	}
	dns := vpnObject{"servers": servers, "final": "dns-0", "reverse_mapping": true}
	hasIPv6 := false
	for _, addr := range wg.addresses {
		hasIPv6 = hasIPv6 || addr.Is6()
	}
	if !hasIPv6 {
		dns["strategy"] = "ipv4_only"
	}
	return vpnObject{
		"log":       vpnObject{"level": "warn"},
		"dns":       dns,
		"inbounds":  []vpnObject{adapter},
		"endpoints": []vpnObject{endpoint},
		"outbounds": []vpnObject{{"type": "direct", "tag": "direct"}},
		"route": vpnObject{"rules": rules, "auto_detect_interface": true, "final": "proxy",
			"default_domain_resolver": "dns-0"},
	}, nil
}

func windowsVPNRules(configs []RulesetConfig, manager *RulesetManager) ([]vpnObject, error) {
	if manager != nil {
		manager.mu.RLock()
		defer manager.mu.RUnlock()
	}
	var rules []vpnObject
	for _, cfg := range configs {
		if !cfg.Enable {
			continue
		}
		kind, val := parseRule(cfg.Rule)
		rule := vpnObject{}
		switch kind {
		case "domain", "domain-suffix", "keyword", "regex", "cidr", "process":
			key := map[string]string{
				"domain": "domain", "domain-suffix": "domain_suffix", "keyword": "domain_keyword",
				"regex": "domain_regex", "cidr": "ip_cidr", "process": "process_name",
			}[kind]
			if kind == "domain" || kind == "domain-suffix" {
				val = normalizeDomain(val)
			}
			rule[key] = []string{strings.TrimSpace(val)}
		case "ip":
			addr, err := netip.ParseAddr(strings.TrimSpace(val))
			if err != nil {
				return nil, fmt.Errorf("некорректное IP-правило")
			}
			addr = addr.Unmap()
			rule["ip_cidr"] = []string{netip.PrefixFrom(addr, addr.BitLen()).String()}
		case "geosite":
			if manager == nil || manager.geosite[strings.ToUpper(val)] == nil {
				return nil, fmt.Errorf("обновите правила маршрутизации: группа %s недоступна", cfg.Rule)
			}
			group := manager.geosite[strings.ToUpper(val)]
			var full, suffix, regex []string
			for domain := range group.full {
				full = append(full, domain)
			}
			for domain := range group.suffix {
				suffix = append(suffix, domain)
			}
			for _, pattern := range group.regex {
				regex = append(regex, pattern.String())
			}
			for key, values := range map[string][]string{"domain": full, "domain_suffix": suffix, "domain_regex": regex} {
				if len(values) > 0 {
					rule[key] = values
				}
			}
		case "geoip":
			if manager == nil || manager.geoip[strings.ToUpper(val)] == nil {
				return nil, fmt.Errorf("обновите правила маршрутизации: группа %s недоступна", cfg.Rule)
			}
			var prefixes []string
			for _, prefix := range manager.geoip[strings.ToUpper(val)].cidrs {
				prefixes = append(prefixes, prefix.String())
			}
			if len(prefixes) > 0 {
				rule["ip_cidr"] = prefixes
			}
		default:
			return nil, fmt.Errorf("неподдерживаемое правило VPN: %s", cfg.Rule)
		}
		if len(rule) == 0 {
			continue
		}
		switch cfg.Policy {
		case PolicyBlock:
			rule["action"] = "reject"
		case PolicyDirect, PolicyProxy:
			rule["action"], rule["outbound"] = "route", cfg.Policy
		default:
			return nil, fmt.Errorf("неизвестная политика маршрутизации")
		}
		rules = append(rules, rule)
	}
	return rules, nil
}
