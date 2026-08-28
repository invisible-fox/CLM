// mocksrv simulates the example slw-nas mDNS responder on 127.0.0.1:5353
// so mdnsmap can be validated end-to-end without real devices.
package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"syscall"
)

const (
	typeA     = 1
	typePTR   = 12
	typeTXT   = 16
	typeAAAA  = 28
	typeSRV   = 33
	classIN   = 1
	mdnsPort  = 5353
	metaQuery = "_services._dns-sd._udp.local"
	target    = "slw-nas.local"
	ipv4      = "127.0.0.1"
	ipv6      = "fe80::265e:beff:fe69:a313"
)

var serviceTypes = []string{
	"_workstation._tcp.local",
	"_http._tcp.local",
	"_smb._tcp.local",
	"_qdiscover._tcp.local",
	"_device-info._tcp.local",
	"_afpovertcp._tcp.local",
}

var instanceName = map[string]string{
	"_workstation._tcp.local": "slw-nas",
	"_http._tcp.local":        "slw-nas",
	"_smb._tcp.local":         "slw-nas",
	"_qdiscover._tcp.local":   "slw-nas",
	"_device-info._tcp.local": "slw-nas(AFP)",
	"_afpovertcp._tcp.local":  "slw-nas(AFP)",
}

var servicePort = map[string]int{
	"_workstation._tcp.local": 9,
	"_http._tcp.local":        5000,
	"_smb._tcp.local":         445,
	"_qdiscover._tcp.local":   5000,
	"_device-info._tcp.local": 0,
	"_afpovertcp._tcp.local":  548,
}

var serviceTXT = map[string][]string{
	"_http._tcp.local":        {"path=/"},
	"_qdiscover._tcp.local":   {"accessType=https", "accessPort=86", "model=TS-X64", "displayModel=TS-464C", "fwVer=5.2.9", "fwBuildNum=20260214"},
	"_device-info._tcp.local": {"model=Xserve"},
}

func encodeName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out
}

func parseQuestion(msg []byte) (qname string, qtype uint16, qlen int) {
	if len(msg) < 12 {
		return "", 0, 0
	}
	pos := 12
	var labels []string
	for {
		if pos >= len(msg) {
			return "", 0, 0
		}
		n := int(msg[pos])
		if n == 0 {
			pos++
			break
		}
		if n&0xc0 == 0xc0 { // compression pointer in question: just consume 2 bytes
			pos += 2
			break
		}
		if pos+1+n > len(msg) {
			return "", 0, 0
		}
		labels = append(labels, string(msg[pos+1:pos+1+n]))
		pos += n + 1
	}
	if pos+4 > len(msg) {
		return "", 0, 0
	}
	qtype = binary.BigEndian.Uint16(msg[pos : pos+2])
	qlen = pos + 4 - 12
	return strings.Join(labels, "."), qtype, qlen
}

func rr(nameBytes []byte, typ uint16, ttl uint32, rdata []byte) []byte {
	var b []byte
	b = append(b, nameBytes...)
	var hdr [10]byte
	binary.BigEndian.PutUint16(hdr[0:2], typ)
	binary.BigEndian.PutUint16(hdr[2:4], classIN)
	binary.BigEndian.PutUint32(hdr[4:8], ttl)
	binary.BigEndian.PutUint16(hdr[8:10], uint16(len(rdata)))
	b = append(b, hdr[:]...)
	b = append(b, rdata...)
	return b
}

func ptrAnswer(qname string) []byte {
	instance := instanceName[qname]
	return encodeName(instance + "." + qname)
}

func buildResponse(req []byte) []byte {
	qname, qtype, qlen := parseQuestion(req)
	if qname == "" || qlen == 0 {
		return nil
	}
	qname = strings.ToLower(qname)
	qBytes := req[12 : 12+qlen]
	namePtr := []byte{0xc0, 0x0c} // compression pointer to the question name
	var answers [][]byte

	ttl := uint32(10)

	if qname == metaQuery && qtype == typePTR {
		for _, st := range serviceTypes {
			answers = append(answers, rr(namePtr, typePTR, ttl, encodeName(st)))
		}
	} else if inst, isType := instanceName[qname]; isType && qtype == typePTR {
		answers = append(answers, rr(namePtr, typePTR, ttl, encodeName(inst+"."+qname)))
	} else if isType := isInstanceQuery(qname); isType {
		instanceFull := qname
		svcType := instanceFull[strings.Index(instanceFull, ".")+1:]
		if qtype == typeSRV {
			var rdata []byte
			var srv [6]byte
			binary.BigEndian.PutUint16(srv[0:2], 0) // priority
			binary.BigEndian.PutUint16(srv[2:4], 0) // weight
			binary.BigEndian.PutUint16(srv[4:6], uint16(servicePort[svcType]))
			rdata = append(rdata, srv[:]...)
			rdata = append(rdata, encodeName(target)...)
			answers = append(answers, rr(namePtr, typeSRV, ttl, rdata))
		} else if qtype == typeTXT {
			var rdata []byte
			for _, s := range serviceTXT[svcType] {
				rdata = append(rdata, byte(len(s)))
				rdata = append(rdata, s...)
			}
			answers = append(answers, rr(namePtr, typeTXT, ttl, rdata))
		}
	} else if qname == target && qtype == typeA {
		answers = append(answers, rr(namePtr, typeA, ttl, net.ParseIP(ipv4).To4()))
	} else if qname == target && qtype == typeAAAA {
		answers = append(answers, rr(namePtr, typeAAAA, ttl, net.ParseIP(ipv6).To16()))
	}

	if len(answers) == 0 {
		return nil
	}

	id := req[0:2]
	var b []byte
	b = append(b, id...)
	var hdr [10]byte
	binary.BigEndian.PutUint16(hdr[0:2], 0x8400) // QR=1 AA=1
	binary.BigEndian.PutUint16(hdr[2:4], 1)      // QD=1
	binary.BigEndian.PutUint16(hdr[4:6], uint16(len(answers)))
	b = append(b, hdr[:]...)
	b = append(b, qBytes...)
	for _, a := range answers {
		b = append(b, a...)
	}
	return b
}

func isInstanceQuery(qname string) bool {
	dot := strings.Index(qname, ".")
	if dot < 0 {
		return false
	}
	svc := qname[dot+1:]
	_, ok := instanceName[svc]
	return ok
}

func main() {
	lc := net.ListenConfig{Control: func(network, address string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(context.Background(), "udp4", "127.0.0.1:5353")
	if err != nil {
		fmt.Println("listen:", err)
		return
	}
	conn := pc.(*net.UDPConn)
	defer conn.Close()
	fmt.Println("mocksrv listening on 127.0.0.1:5353")
	buf := make([]byte, 2048)
	for {
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		resp := buildResponse(buf[:n])
		if resp != nil {
			_, _ = conn.WriteToUDP(resp, src)
		}
	}
}
