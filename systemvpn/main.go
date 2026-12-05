// The Windows VPN engine receives its configuration over stdin and releases the
// TUN interface when the parent closes the pipe, including on parent exit.
package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter/certificate"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/adapter/service"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/direct"
	"github.com/sagernet/sing-box/protocol/tun"
	"github.com/sagernet/sing-box/protocol/wireguard"
	"github.com/sagernet/sing/common/json"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	inbounds := inbound.NewRegistry()
	tun.RegisterInbound(inbounds)
	outbounds := outbound.NewRegistry()
	direct.RegisterOutbound(outbounds)
	endpoints := endpoint.NewRegistry()
	wireguard.RegisterEndpoint(endpoints)
	dnsTransports := dns.NewTransportRegistry()
	transport.RegisterUDP(dnsTransports)
	ctx, cancel := context.WithCancel(box.Context(context.Background(), inbounds, outbounds,
		endpoints, dnsTransports, service.NewRegistry(), certificate.NewRegistry()))
	defer cancel()

	input := bufio.NewReader(os.Stdin)
	raw, err := input.ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("VPN configuration pipe closed")
	}
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, raw)
	if err != nil {
		return fmt.Errorf("invalid VPN configuration: %w", err)
	}
	engine, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return fmt.Errorf("initialize VPN: %w", err)
	}
	defer engine.Close()
	if len(os.Args) > 1 && os.Args[1] == "check" {
		return nil
	}
	go func() {
		_, _ = io.Copy(io.Discard, input)
		cancel()
	}()
	if err := engine.Start(); err != nil {
		return fmt.Errorf("start VPN: %w", err)
	}
	fmt.Println("VPN_READY")
	if len(os.Args) > 1 && os.Args[1] == "probe" {
		go func() {
			if result := probeWindowsInternet(ctx); ctx.Err() == nil {
				fmt.Println(result)
			}
		}()
	}
	<-ctx.Done()
	return nil
}
