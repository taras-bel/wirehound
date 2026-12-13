# WireHound

Passive network security sniffer written in C++: it analyzes live traffic or
pcap/pcapng captures and reports security-relevant protocols with their attack
impact, tooling and mitigations.

> **Authorized testing only.** Use it only on networks you own or are
> permitted to test. It is completely passive: it sends nothing on the wire.

## What it detects

28 protocol families: CDP, LLDP, STP, DTP, OSPF, EIGRP, BGP, VRRP, HSRP, GLBP,
ARP, DHCP, DHCPv6, LLMNR, NBT-NS, mDNS, SNMP, IGMP, ICMPv6, SSDP, MNDP,
EAPOL/MACsec, VLAN 802.1Q, S7COMM, ModbusTCP, TACACS+ and more.

Each finding carries the attack impact (e.g. VLAN hopping, rogue DHCP/MITM,
AAA bypass), useful tooling, source/destination IP and MAC, the vendor from the
OUI table, and a mitigation hint.

## Modes

- **Cold mode**: analyze an existing `.pcap` / `.pcapng` dump
- **Hot mode**: live capture on an interface (Linux `AF_PACKET`, Windows Npcap)

## Usage

```
wirehound --interface eth0 [--timer N] [--output file.pcap]
wirehound --input file.pcap
wirehound --interface eth0 --passive-arp [--timer N]
wirehound --interface eth0 --search-vlan [--timer N]
wirehound --input file.pcap --json findings.json --summary --filter cdp
```

| Option | Meaning |
|---|---|
| `--interface` | interface for live capture |
| `--timer` | capture duration in seconds (hot mode) |
| `--output` | save captured traffic (pcap or pcapng by extension) |
| `--input` | analyze an existing capture (cold mode) |
| `--passive-arp` | passive host discovery (writes `wirehound_passive_arp.txt`) |
| `--search-vlan` | VLAN discovery (writes `wirehound_discovered_vlan.txt`) |
| `--json FILE` | findings, ARP hosts and VLANs as JSON |
| `--filter SUBSTR` | only show findings matching the substring |
| `--summary` | per-protocol summary at the end |

## Layout

```
wirehound.cpp    CLI, state, output
pcap_file.h/.cpp classic pcap + pcapng reader/writer (no libpcap needed)
protocols.h/.cpp Ethernet/VLAN/IPv4/ARP/UDP/TCP + protocol detectors
oui.h/.cpp + oui_table.inc  IEEE OUI vendor table (+ runtime oui.csv)
capture.h/.cpp   live capture: Linux AF_PACKET / Windows Npcap
make_test_pcap.cpp  test capture generator
build_wirehound.ps1 Windows (MSVC) build
```

## Build

Windows:

```powershell
.\build_wirehound.ps1
```

Linux:

```bash
g++ -std=c++17 -O2 wirehound.cpp pcap_file.cpp protocols.cpp oui.cpp capture.cpp -o wirehound
```

## Tests

The local verification harness generates a test capture, analyzes it in cold
mode, converts it to pcapng, checks that the analysis is byte-identical, and
re-reads the live-mode output. `make_test_pcap.exe` builds the fixture.

## Limitations

- Live capture is implemented for Windows (Npcap) and Linux (`AF_PACKET`);
  macOS/BSD would need a BPF capture backend.
- Only Ethernet (DLT_EN10MB) and raw IP link types are parsed.
- No fragmentation reassembly; IPv6 support is limited to ICMPv6/NDP parsing.

## License

GPL-3.0-or-later.
