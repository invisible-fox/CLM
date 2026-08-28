package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"mdnsmap/internal/mdns"
)

func main() {
	var cidr, portRange, format, ifaceName string
	var timeout time.Duration
	var concurrency, maxHosts int
	flag.StringVar(&cidr, "cidr", "", "IPv4 CIDR to scan, for example 192.168.1.0/24")
	flag.StringVar(&portRange, "ports", "1-65535", "ports to include, for example 80,443,5000-5010")
	flag.DurationVar(&timeout, "timeout", 3*time.Second, "mDNS collection and per-service probe timeout")
	flag.IntVar(&concurrency, "concurrency", 32, "maximum concurrent service probes")
	flag.IntVar(&maxHosts, "max-hosts", 4096, "maximum number of addresses in the CIDR")
	flag.StringVar(&format, "format", "text", "output format: text or json")
	flag.StringVar(&ifaceName, "interface", "", "local interface used for TCP probes")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "mdnsmap - mDNS/DNS-SD network asset mapper\n\nUsage: mdnsmap -cidr 192.168.1.0/24 -ports 80,445,5000\n\nOptions:\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if cidr == "" {
		flag.Usage()
		os.Exit(2)
	}
	ports, err := mdns.ParsePortRange(portRange)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ports:", err)
		os.Exit(2)
	}
	hostCount, err := mdns.CountHosts(cidr, maxHosts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cidr:", err)
		os.Exit(2)
	}
	_ = hostCount
	portSet := make(map[int]bool, len(ports))
	for _, p := range ports {
		portSet[p] = true
	}
	var iface *net.Interface
	if ifaceName != "" {
		iface, err = net.InterfaceByName(ifaceName)
		if err != nil {
			fmt.Fprintln(os.Stderr, "interface:", err)
			os.Exit(2)
		}
	}
	result, err := mdns.Scan(context.Background(), cidr, portSet, timeout, iface, concurrency, maxHosts)
	if err != nil {
		fmt.Fprintln(os.Stderr, "scan:", err)
		os.Exit(1)
	}
	switch strings.ToLower(format) {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(result)
	case "text":
		fmt.Print(mdns.FormatText(result))
	default:
		fmt.Fprintln(os.Stderr, "format must be text or json")
		os.Exit(2)
	}
}
