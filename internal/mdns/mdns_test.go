package mdns

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
)

func TestParsePortRange(t *testing.T) {
	got, err := ParsePortRange("80, 443,5000-5002,80")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{80, 443, 5000, 5001, 5002}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
	for _, input := range []string{"0", "65536", "10-9", "x"} {
		if _, err := ParsePortRange(input); err == nil {
			t.Errorf("expected error for %q", input)
		}
	}
}

func TestCountHosts(t *testing.T) {
	if n, err := CountHosts("192.168.1.0/30", 10); err != nil || n != 4 {
		t.Fatalf("got %d, %v", n, err)
	}
	if _, err := CountHosts("10.0.0.0/16", 100); err == nil {
		t.Fatal("expected max-hosts error")
	}
}

func TestParseTXT(t *testing.T) {
	got := parseTXT([]byte{3, 'a', '=', '1', 3, 'f', 'o', 'o'})
	if got["a"] != "1" || got["foo"] != "" {
		t.Fatalf("unexpected TXT map: %#v", got)
	}
}

func TestParseDNSWireRecords(t *testing.T) {
	var packet bytes.Buffer
	header := []uint16{0, 0, 0, 5, 0, 0}
	for _, v := range header {
		_ = binary.Write(&packet, binary.BigEndian, v)
	}
	addName := func(name string) {
		for _, label := range strings.Split(name, ".") {
			packet.WriteByte(byte(len(label)))
			packet.WriteString(label)
		}
		packet.WriteByte(0)
	}
	addRR := func(name string, typ uint16, ttl uint32, data []byte) {
		addName(name)
		_ = binary.Write(&packet, binary.BigEndian, typ)
		_ = binary.Write(&packet, binary.BigEndian, uint16(classIN))
		_ = binary.Write(&packet, binary.BigEndian, ttl)
		_ = binary.Write(&packet, binary.BigEndian, uint16(len(data)))
		packet.Write(data)
	}
	var ptr bytes.Buffer
	addNameTo := func(b *bytes.Buffer, name string) {
		for _, label := range strings.Split(name, ".") {
			b.WriteByte(byte(len(label)))
			b.WriteString(label)
		}
		b.WriteByte(0)
	}
	addNameTo(&ptr, "nas._http._tcp.local")
	addRR("_http._tcp.local", typePTR, 10, ptr.Bytes())
	var srv bytes.Buffer
	_ = binary.Write(&srv, binary.BigEndian, uint16(0))
	_ = binary.Write(&srv, binary.BigEndian, uint16(0))
	_ = binary.Write(&srv, binary.BigEndian, uint16(5000))
	addNameTo(&srv, "nas.local")
	addRR("nas._http._tcp.local", typeSRV, 10, srv.Bytes())
	addRR("nas._http._tcp.local", typeTXT, 10, []byte{6, 'p', 'a', 't', 'h', '=', '/'})
	addRR("nas.local", typeA, 10, []byte{192, 168, 1, 10})
	addRR("nas.local", typeAAAA, 10, net.ParseIP("fe80::1").To16())

	records, err := parsePacket(packet.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 5 {
		t.Fatalf("got %d records, want 5", len(records))
	}
	result := aggregate(records, []net.IP{net.ParseIP("192.168.1.10")}, map[int]bool{5000: true})
	if len(result.Services) != 1 || result.Services[0].Path != "/" {
		t.Fatalf("unexpected aggregate: %#v", result.Services)
	}
}

func TestAggregateRetainsMultipleServiceTypes(t *testing.T) {
	records := []record{
		{name: "_http._tcp.local", typ: typePTR, data: "nas._http._tcp.local", ttl: 10},
		{name: "_qdiscover._tcp.local", typ: typePTR, data: "nas._qdiscover._tcp.local", ttl: 10},
		{name: "nas._http._tcp.local", typ: typeSRV, data: srvData{target: "nas.local", port: 5000}, ttl: 10},
		{name: "nas._qdiscover._tcp.local", typ: typeSRV, data: srvData{target: "nas.local", port: 5000}, ttl: 10},
		{name: "nas.local", typ: typeA, data: "192.168.1.10", ttl: 10},
		{name: "nas.local", typ: typeAAAA, data: "fe80::1", ttl: 10},
		{name: "nas._qdiscover._tcp.local", typ: typeTXT, data: map[string]string{"accessType": "https"}, ttl: 10},
	}
	result := aggregate(records, []net.IP{net.ParseIP("192.168.1.10")}, map[int]bool{5000: true})
	if len(result.Services) != 2 {
		t.Fatalf("got %d services, want 2", len(result.Services))
	}
	text := FormatText(result)
	for _, needle := range []string{"5000/tcp http:", "5000/tcp qdiscover:", "accessType=https", "IPv6=fe80::1", "_http._tcp.local"} {
		if !strings.Contains(text, needle) {
			t.Fatalf("output missing %q: %s", needle, text)
		}
	}
}

func TestHTTPBannerProbe(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		request := make([]byte, 512)
		_, _ = server.Read(request)
		_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nServer: TestDevice/1.2\r\nContent-Length: 0\r\n\r\n")
	}()
	got := probeHTTP(client, Service{Hostname: "nas.local", Path: "/", TXT: map[string]string{"model": "TS-464C"}})
	for _, needle := range []string{"path=/", "model=TS-464C", "HTTP/1.1 200 OK", "Server=TestDevice/1.2"} {
		if !strings.Contains(got, needle) {
			t.Fatalf("banner missing %q: %s", needle, got)
		}
	}
}

func TestFormatTextDeviceInfo(t *testing.T) {
	got := FormatText(Result{Services: []Service{{Type: "device-info", Name: "nas(AFP)", Hostname: "nas.local", TXT: map[string]string{"model": "Xserve"}, Banner: "model=Xserve"}}})
	if !strings.Contains(got, "device-info:\n") {
		t.Fatalf("device-info header missing: %s", got)
	}
}
