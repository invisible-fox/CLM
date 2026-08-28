# mdnsmap

mdnsmap is a dependency-free Go CLI for discovering mDNS/DNS-SD assets in
an IPv4 CIDR and retaining services whose advertised ports fall in a requested
port range.

It collects the full DNS-SD chain:

- service-type PTR records;
- instance PTR, SRV and TXT records;
- A and AAAA addresses and TTL values;
- HTTP status and Server header, TLS HTTP response, SMB negotiation, or a
  printable/hex TCP greeting where applicable.

TXT properties are always kept in the banner, so vendor-specific fields such
as model, fwVer, fwBuildNum, accessType, and accessPort are not lost.

## Build

```powershell
go test ./...
go build -o mdnsmap.exe ./cmd/mdnsmap
```

## Usage

```powershell
.\mdnsmap.exe -cidr 192.168.1.0/24 -ports 9,80,445,548,5000
.\mdnsmap.exe -cidr 10.10.0.0/16 -ports 1-10000 -max-hosts 65536 -format json
```

Important options:

```text
-cidr         IPv4 CIDR to scan (required)
-ports        comma-separated ports and inclusive ranges (default 1-65535)
-timeout      total mDNS collection time and probe timeout (default 3s)
-concurrency  maximum simultaneous TCP banner probes (default 32)
-max-hosts    CIDR enumeration safety limit (default 4096)
-interface    local interface name used for TCP probes
-format       text or json
```

The process sends the standard multicast discovery query to 224.0.0.251:5353
and unicast mDNS queries to addresses in the requested CIDR. Run it only on
networks you are authorized to assess. Windows Firewall or the host firewall
may need to allow outbound UDP/5353 and the requested TCP ports.

Text output is designed to match common DNS-SD reports:

```text
services:
5000/tcp qdiscover:
Name=slw-nas
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessPort=86,accessType=https,displayModel=TS-464C,fwBuildNum=20260214,fwVer=5.2.9,model=TS-X64
answers:
PTR:
_qdiscover._tcp.local
```

JSON output exposes ip, port, protocol, type, name, hostname, ipv4, ipv6, ttl,
txt, path, and banner for downstream processing.
