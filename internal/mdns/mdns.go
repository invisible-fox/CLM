// Package mdns contains the mDNS/DNS-SD scanner and banner probes.
package mdns

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	mdnsPort      = 5353
	multicastIPv4 = "224.0.0.251"
	classIN       = 1
	typeA         = 1
	typePTR       = 12
	typeTXT       = 16
	typeAAAA      = 28
	typeSRV       = 33
)

// Service is an observed DNS-SD service and the banner collected from it.
type Service struct {
	IP       string            `json:"ip"`
	Port     int               `json:"port"`
	Protocol string            `json:"protocol"`
	Type     string            `json:"type"`
	Name     string            `json:"name"`
	Hostname string            `json:"hostname"`
	IPv4     string            `json:"ipv4,omitempty"`
	IPv6     string            `json:"ipv6,omitempty"`
	TTL      uint32            `json:"ttl"`
	TXT      map[string]string `json:"txt,omitempty"`
	Path     string            `json:"path,omitempty"`
	Banner   string            `json:"banner,omitempty"`
}

// Result is the complete scan result.
type Result struct {
	Services []Service `json:"services"`
	PTR      []string  `json:"ptr_answers,omitempty"`
}

type record struct {
	name   string
	typ    uint16
	ttl    uint32
	data   any
	source string
}

type srvData struct {
	target string
	port   uint16
}

// ParsePortRange parses comma-separated ports and inclusive ranges.
func ParsePortRange(value string) ([]int, error) {
	if strings.TrimSpace(value) == "" {
		return nil, errors.New("empty port range")
	}
	set := map[int]bool{}
	for _, token := range strings.Split(value, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		parts := strings.Split(token, "-")
		if len(parts) > 2 {
			return nil, fmt.Errorf("invalid port range %q", token)
		}
		start, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			return nil, fmt.Errorf("invalid port %q", token)
		}
		end := start
		if len(parts) == 2 {
			end, err = strconv.Atoi(strings.TrimSpace(parts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid port range %q", token)
			}
		}
		if start < 1 || end > 65535 || start > end {
			return nil, fmt.Errorf("port out of range %q", token)
		}
		for p := start; p <= end; p++ {
			set[p] = true
		}
	}
	ports := make([]int, 0, len(set))
	for p := range set {
		ports = append(ports, p)
	}
	sort.Ints(ports)
	if len(ports) == 0 {
		return nil, errors.New("empty port range")
	}
	return ports, nil
}

// CountHosts validates a CIDR and returns its address count.
func CountHosts(cidr string, maxHosts int) (int, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, fmt.Errorf("invalid CIDR: %w", err)
	}
	if network.IP.To4() == nil {
		return 0, errors.New("only IPv4 CIDR input is supported")
	}
	ones, bits := network.Mask.Size()
	if bits != 32 {
		return 0, errors.New("only IPv4 CIDR input is supported")
	}
	if ones < 8 {
		return 0, fmt.Errorf("CIDR prefix /%d is too broad; minimum is /8", ones)
	}
	count := 1 << uint(bits-ones)
	if maxHosts > 0 && count > maxHosts {
		return count, fmt.Errorf("CIDR contains %d hosts; limit is %d", count, maxHosts)
	}
	return count, nil
}

func hosts(cidr string, maxHosts int) ([]net.IP, error) {
	_, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR: %w", err)
	}
	count, err := CountHosts(cidr, maxHosts)
	if err != nil {
		return nil, err
	}
	base := binary.BigEndian.Uint32(network.IP.To4())
	out := make([]net.IP, 0, count)
	for i := 0; i < count; i++ {
		ip := make(net.IP, net.IPv4len)
		binary.BigEndian.PutUint32(ip, base+uint32(i))
		out = append(out, ip)
	}
	return out, nil
}

// Scan performs an mDNS/DNS-SD query, follows PTR/SRV/TXT/A/AAAA records,
// and probes matching TCP services for protocol banners.
func Scan(ctx context.Context, cidr string, ports map[int]bool, timeout time.Duration, iface *net.Interface, concurrency, maxHosts int) (Result, error) {
	h, err := hosts(cidr, maxHosts)
	if err != nil {
		return Result{}, err
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	if concurrency < 1 {
		concurrency = 32
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return Result{}, fmt.Errorf("open UDP socket: %w", err)
	}
	defer conn.Close()
	targets := make([]*net.UDPAddr, 0, len(h)+1)
	targets = append(targets, &net.UDPAddr{IP: net.ParseIP(multicastIPv4), Port: mdnsPort})
	for _, ip := range h {
		targets = append(targets, &net.UDPAddr{IP: ip, Port: mdnsPort})
	}
	started := time.Now()
	deadline := started.Add(timeout)
	send := func(name string, typ uint16) {
		query := buildQuery(name, typ)
		for _, target := range targets {
			_, _ = conn.WriteToUDP(query, target)
		}
	}
	send("_services._dns-sd._udp.local", typePTR)
	var records []record
	collectUntil := func(until time.Time) {
		_ = conn.SetReadDeadline(until)
		for time.Now().Before(until) {
			buf := make([]byte, 9000)
			n, source, readErr := conn.ReadFromUDP(buf)
			if readErr != nil {
				if ne, ok := readErr.(net.Error); ok && ne.Timeout() {
					return
				}
				continue
			}
			rs, parseErr := parsePacket(buf[:n])
			if parseErr == nil {
				for i := range rs {
					rs[i].source = source.IP.String()
				}
				records = append(records, rs...)
			}
		}
	}
	// The meta query returns service types. Follow those PTRs, then request
	// SRV/TXT details for each instance.
	collectUntil(started.Add(timeout / 3))
	serviceTypes := map[string]bool{}
	for _, r := range records {
		if r.typ == typePTR && r.name == "_services._dns-sd._udp.local" {
			serviceTypes[normalizeName(r.data.(string))] = true
		}
	}
	for serviceType := range serviceTypes {
		send(serviceType, typePTR)
	}
	collectUntil(started.Add(2 * timeout / 3))
	for _, r := range records {
		if r.typ == typePTR && (strings.HasSuffix(r.name, "._tcp.local") || strings.HasSuffix(r.name, "._udp.local")) {
			instance := r.data.(string)
			send(instance, typeSRV)
			send(instance, typeTXT)
		}
	}
	addressPass := started.Add(5 * timeout / 6)
	if addressPass.Before(started.Add(2 * timeout / 3)) {
		addressPass = started.Add(2 * timeout / 3)
	}
	collectUntil(addressPass)
	targetsSeen := map[string]bool{}
	for _, r := range records {
		if r.typ == typeSRV {
			target := normalizeName(r.data.(srvData).target)
			if !targetsSeen[target] {
				targetsSeen[target] = true
				send(target, typeA)
				send(target, typeAAAA)
			}
		}
	}
	collectUntil(deadline)
	result := aggregate(records, h, ports)
	probeBanners(ctx, &result, timeout, iface, concurrency)
	return result, nil
}

func buildQuery(name string, typ uint16) []byte {
	b := &bytes.Buffer{}
	_ = binary.Write(b, binary.BigEndian, uint16(0))
	_ = binary.Write(b, binary.BigEndian, uint16(1))
	_ = binary.Write(b, binary.BigEndian, uint16(0))
	_ = binary.Write(b, binary.BigEndian, uint16(0))
	_ = binary.Write(b, binary.BigEndian, uint16(0))
	_ = binary.Write(b, binary.BigEndian, uint16(0))
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	_ = binary.Write(b, binary.BigEndian, typ)
	_ = binary.Write(b, binary.BigEndian, uint16(classIN))
	return b.Bytes()
}

func parsePacket(msg []byte) ([]record, error) {
	if len(msg) < 12 {
		return nil, errors.New("short DNS packet")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	total := int(binary.BigEndian.Uint16(msg[6:8])) + int(binary.BigEndian.Uint16(msg[8:10])) + int(binary.BigEndian.Uint16(msg[10:12]))
	off := 12
	for i := 0; i < qd; i++ {
		_, next, err := readName(msg, off)
		if err != nil || next+4 > len(msg) {
			return nil, errors.New("bad DNS question")
		}
		off = next + 4
	}
	records := make([]record, 0, total)
	for i := 0; i < total; i++ {
		name, next, err := readName(msg, off)
		if err != nil || next+10 > len(msg) {
			return nil, errors.New("bad DNS RR name")
		}
		off = next
		typ := binary.BigEndian.Uint16(msg[off : off+2])
		class := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, errors.New("short DNS RDATA")
		}
		dataOff := off
		off += rdlen
		if class&0x7fff != classIN {
			continue
		}
		var data any
		switch typ {
		case typePTR:
			d, _, e := readName(msg, dataOff)
			if e == nil {
				data = d
			}
		case typeSRV:
			if rdlen >= 6 {
				target, _, e := readName(msg, dataOff+6)
				if e == nil {
					data = srvData{target: target, port: binary.BigEndian.Uint16(msg[dataOff+4 : dataOff+6])}
				}
			}
		case typeTXT:
			data = parseTXT(msg[dataOff : dataOff+rdlen])
		case typeA:
			if rdlen == 4 {
				data = net.IPv4(msg[dataOff], msg[dataOff+1], msg[dataOff+2], msg[dataOff+3]).String()
			}
		case typeAAAA:
			if rdlen == 16 {
				data = net.IP(msg[dataOff : dataOff+rdlen]).String()
			}
		}
		if data != nil {
			records = append(records, record{name: normalizeName(name), typ: typ, ttl: ttl, data: data})
		}
	}
	return records, nil
}

func readName(msg []byte, off int) (string, int, error) {
	if off >= len(msg) {
		return "", off, errors.New("DNS name offset out of bounds")
	}
	labels := []string{}
	pos, next := off, off
	jumped := false
	for steps := 0; steps < 128; steps++ {
		if pos >= len(msg) {
			return "", next, errors.New("DNS name out of bounds")
		}
		n := int(msg[pos])
		if n == 0 {
			if !jumped {
				next = pos + 1
			}
			return strings.Join(labels, "."), next, nil
		}
		if n&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				return "", next, errors.New("bad DNS compression pointer")
			}
			if !jumped {
				next = pos + 2
			}
			pos = (n&0x3f)<<8 | int(msg[pos+1])
			jumped = true
			continue
		}
		if n > 63 || pos+1+n > len(msg) {
			return "", next, errors.New("bad DNS label")
		}
		labels = append(labels, string(msg[pos+1:pos+1+n]))
		pos += n + 1
		if !jumped {
			next = pos
		}
	}
	return "", next, errors.New("DNS compression pointer loop")
}

func normalizeName(s string) string {
	return strings.TrimSuffix(strings.ToLower(s), ".")
}

func parseTXT(data []byte) map[string]string {
	out := map[string]string{}
	for len(data) > 0 {
		n := int(data[0])
		data = data[1:]
		if n > len(data) {
			n = len(data)
		}
		item := string(data[:n])
		data = data[n:]
		key, value, ok := strings.Cut(item, "=")
		if ok {
			out[key] = value
		} else if item != "" {
			out[item] = ""
		}
	}
	return out
}

func aggregate(records []record, hosts []net.IP, ports map[int]bool) Result {
	hostSet := map[string]bool{}
	for _, h := range hosts {
		hostSet[h.String()] = true
	}
	ptrMap := map[string][]string{}
	ptrAnswers := map[string]bool{}
	srvMap := map[string]srvData{}
	txtMap := map[string]map[string]string{}
	aMap := map[string]string{}
	aaaaMap := map[string]string{}
	for _, r := range records {
		switch r.typ {
		case typePTR:
			target := normalizeName(r.data.(string))
			if strings.HasSuffix(r.name, "._tcp.local") || strings.HasSuffix(r.name, "._udp.local") {
				ptrMap[target] = append(ptrMap[target], r.name)
				ptrAnswers[r.name] = true
			} else if r.name == "_services._dns-sd._udp.local" {
				ptrAnswers[target] = true
			}
		case typeSRV:
			srvMap[r.name] = r.data.(srvData)
		case typeTXT:
			txtMap[r.name] = r.data.(map[string]string)
		case typeA:
			aMap[r.name] = r.data.(string)
		case typeAAAA:
			aaaaMap[r.name] = r.data.(string)
		}
	}
	services := []Service{}
	seen := map[string]bool{}
	for instance, serviceTypes := range ptrMap {
		srv, ok := srvMap[instance]
		if !ok {
			continue
		}
		for _, serviceType := range serviceTypes {
			port := int(srv.port)
			if port != 0 && len(ports) > 0 && !ports[port] {
				continue
			}
			target := normalizeName(srv.target)
			ip := aMap[target]
			if ip == "" {
				ip = aMap[instance]
			}
			if ip == "" {
				for _, r := range records {
					if r.source != "" && (r.name == target || r.name == instance) && hostSet[r.source] {
						ip = r.source
						break
					}
				}
			}
			if ip == "" && len(hosts) == 1 {
				ip = hosts[0].String()
			}
			if ip == "" || (!hostSet[ip] && len(hostSet) > 0) {
				continue
			}
			proto := "tcp"
			if strings.Contains(serviceType, "._udp.") {
				proto = "udp"
			}
			shortType := serviceType
			if strings.HasPrefix(shortType, "_") {
				shortType = shortType[1:]
			}
			shortType = strings.TrimSuffix(shortType, ".local")
			shortType = strings.TrimSuffix(shortType, "._tcp")
			shortType = strings.TrimSuffix(shortType, "._udp")
			name := strings.TrimSuffix(instance, "."+serviceType)
			txt := txtMap[instance]
			key := ip + ":" + strconv.Itoa(port) + ":" + proto + ":" + shortType
			if seen[key] {
				continue
			}
			seen[key] = true
			service := Service{
				IP: ip, Port: port, Protocol: proto, Type: shortType, Name: name,
				Hostname: target, IPv4: ip, IPv6: aaaaMap[target], TTL: srvTTL(records, instance),
				TXT: txt, Path: txt["path"],
			}
			service.Banner = formatTXTBanner(service)
			services = append(services, service)
		}
	}
	sort.Slice(services, func(i, j int) bool {
		if services[i].IP != services[j].IP {
			return services[i].IP < services[j].IP
		}
		if services[i].Port != services[j].Port {
			return services[i].Port < services[j].Port
		}
		return services[i].Type < services[j].Type
	})
	ptr := make([]string, 0, len(ptrAnswers))
	for p := range ptrAnswers {
		ptr = append(ptr, p)
	}
	sort.Strings(ptr)
	return Result{Services: services, PTR: ptr}
}

func srvTTL(records []record, name string) uint32 {
	for _, r := range records {
		if r.typ == typeSRV && r.name == name {
			return r.ttl
		}
	}
	return 0
}

func probeBanners(ctx context.Context, result *Result, timeout time.Duration, iface *net.Interface, concurrency int) {
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i := range result.Services {
		wg.Add(1)
		go func(s *Service) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()
			per := timeout
			if per > 1500*time.Millisecond {
				per = 1500 * time.Millisecond
			}
			s.Banner = probe(ctx, *s, per, iface)
		}(&result.Services[i])
	}
	wg.Wait()
}

func probe(ctx context.Context, s Service, timeout time.Duration, iface *net.Interface) string {
	if s.Protocol != "tcp" || s.Port <= 0 {
		return formatTXTBanner(s)
	}
	lt := strings.ToLower(s.Type)
	if strings.Contains(lt, "https") || s.Port == 443 {
		return probeHTTPS(ctx, s, timeout, iface)
	}
	dialer := net.Dialer{Timeout: timeout}
	if iface != nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
					dialer.LocalAddr = &net.TCPAddr{IP: ipnet.IP.To4()}
					break
				}
			}
		}
	}
	address := net.JoinHostPort(s.IP, strconv.Itoa(s.Port))
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return formatTXTBanner(s)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if strings.Contains(lt, "http") || s.Port == 80 || s.Port == 8080 || s.Port == 8000 || s.Port == 5000 {
		return probeHTTP(conn, s)
	}
	if strings.Contains(lt, "smb") || s.Port == 445 {
		_, _ = conn.Write(smbNegotiate)
		b := make([]byte, 512)
		n, _ := conn.Read(b)
		return combineBanner(formatTXTBanner(s), parseSMBBanner(b[:n]))
	}
	b := make([]byte, 512)
	n, _ := conn.Read(b)
	return combineBanner(formatTXTBanner(s), printable(b[:n]))
}

func formatTXTBanner(s Service) string {
	parts := []string{}
	if s.Path != "" {
		parts = append(parts, "path="+s.Path)
	}
	keys := make([]string, 0, len(s.TXT))
	for k := range s.TXT {
		if k != "path" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if s.TXT[k] == "" {
			parts = append(parts, k)
		} else {
			parts = append(parts, k+"="+s.TXT[k])
		}
	}
	return strings.Join(parts, ",")
}

func combineBanner(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + " | " + b
}

func probeHTTP(conn net.Conn, s Service) string {
	path := s.Path
	if path == "" {
		path = "/"
	}
	req := "HEAD " + path + " HTTP/1.1\r\nHost: " + s.Hostname + "\r\nConnection: close\r\nUser-Agent: mdnsmap/1.0\r\n\r\n"
	_, _ = io.WriteString(conn, req)
	b := make([]byte, 4096)
	n, _ := conn.Read(b)
	response := string(b[:n])
	line := strings.SplitN(response, "\r\n", 2)[0]
	server := headerValue(response, "Server")
	if server != "" {
		line += "; Server=" + server
	}
	return combineBanner(formatTXTBanner(s), line)
}

func probeHTTPS(ctx context.Context, s Service, timeout time.Duration, iface *net.Interface) string {
	d := &net.Dialer{Timeout: timeout}
	if iface != nil {
		if addrs, err := iface.Addrs(); err == nil {
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.To4() != nil {
					d.LocalAddr = &net.TCPAddr{IP: ipnet.IP.To4()}
					break
				}
			}
		}
	}
	tlsDialer := tls.Dialer{NetDialer: d, Config: &tls.Config{InsecureSkipVerify: true, ServerName: s.Hostname}}
	conn, err := tlsDialer.DialContext(ctx, "tcp", net.JoinHostPort(s.IP, strconv.Itoa(s.Port)))
	if err != nil {
		return formatTXTBanner(s)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return probeHTTP(conn, s)
}

func headerValue(response, key string) string {
	re := regexp.MustCompile("(?im)^" + regexp.QuoteMeta(key) + ":\\s*([^\\r\\n]+)")
	m := re.FindStringSubmatch(response)
	if len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func printable(b []byte) string {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return ""
	}
	for _, c := range b {
		if c < 32 && c != '\r' && c != '\n' && c != '\t' {
			return "hex=" + hex.EncodeToString(b)
		}
	}
	return strings.TrimSpace(string(b))
}

func parseSMBBanner(b []byte) string {
	if len(b) >= 8 && bytes.Equal(b[4:8], []byte{0xfe, 'S', 'M', 'B'}) {
		return "SMB2 negotiate response"
	}
	if len(b) >= 8 && bytes.Equal(b[4:8], []byte{'S', 'M', 'B'}) {
		return "SMB negotiate response"
	}
	return ""
}

var smbNegotiate = []byte{
	0x00, 0x00, 0x00, 0x54, 0xfe, 0x53, 0x4d, 0x42, 0x40, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
}

// FormatText renders a stable, grep-friendly report similar to DNS-SD tools.
func FormatText(result Result) string {
	var b strings.Builder
	b.WriteString("services:\n")
	for _, s := range result.Services {
		if s.Port == 0 {
			fmt.Fprintf(&b, "%s:\n", s.Type)
		} else {
			fmt.Fprintf(&b, "%d/%s %s:\n", s.Port, s.Protocol, s.Type)
		}
		fmt.Fprintf(&b, "Name=%s\n", s.Name)
		if s.IPv4 != "" {
			fmt.Fprintf(&b, "IPv4=%s\n", s.IPv4)
		}
		if s.IPv6 != "" {
			fmt.Fprintf(&b, "IPv6=%s\n", s.IPv6)
		}
		if s.Hostname != "" {
			fmt.Fprintf(&b, "Hostname=%s\n", s.Hostname)
		}
		if s.TTL != 0 {
			fmt.Fprintf(&b, "TTL=%d\n", s.TTL)
		}
		if s.Banner != "" {
			b.WriteString(s.Banner)
			b.WriteByte('\n')
		}
	}
	b.WriteString("answers:\nPTR:\n")
	for _, p := range result.PTR {
		b.WriteString(p)
		b.WriteByte('\n')
	}
	return b.String()
}
