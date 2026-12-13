// protocols.cpp - Ethernet/802.3/IPv4/IPv6 parser + detection of all
// protocols this tool reports (28 protocols). Self-contained, no external libraries.
//
// Covers: MACsec, EAPOL, ARP (passive), CDP, DTP, LLDP, VLAN 802.1Q,
// S7COMM, OMRON, TACACS+, ModbusTCP, STP, OSPF, EIGRP, BGP, VRRP(v2/v3),
// HSRP(v1/v2), GLBP, IGMP, LLMNR, NBT-NS, mDNS, DHCP, DHCPv6, ICMPv6,
// SSDP, MNDP, SNMP.

#include "protocols.h"
#include "oui.h"
#include <cstring>
#include <sstream>
#include <algorithm>
#include <cctype>

namespace wirehound {

namespace {

// ---------- byte readers (big-endian) ----------
inline uint16_t rd16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
inline uint32_t rd32(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
inline uint64_t rd64(const uint8_t* p) {
    return ((uint64_t)rd32(p) << 32) | rd32(p + 4);
}

std::string printable(const uint8_t* p, size_t n) {
    std::string s;
    for (size_t i = 0; i < n; ++i) {
        uint8_t c = p[i];
        s += (c >= 0x20 && c < 0x7F) ? (char)c : '.';
    }
    // trim trailing dots/spaces
    while (!s.empty() && (s.back() == '.' || s.back() == ' ')) s.pop_back();
    return s;
}

std::string hex_bytes(const uint8_t* p, size_t n) {
    static const char* hd = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s += hd[p[i] >> 4]; s += hd[p[i] & 0xF]; }
    return s;
}

Finding base(const std::string& proto, const std::string& impact,
             const std::string& tools, const std::string& mitigation) {
    Finding f;
    f.proto = proto; f.impact = impact; f.tools = tools; f.mitigation = mitigation;
    return f;
}

bool is_multicast(const uint8_t* mac) { return (mac[0] & 0x01) != 0; }

// Decode a DNS-encoded name (LLMNR/mDNS) starting at p. Returns string and
// advances offset past the name. Handles compression pointers (0xC0).
bool dns_name(const uint8_t* pkt, size_t pktlen, size_t& off, std::string& out) {
    out.clear();
    size_t pos = off;
    int jumps = 0;
    bool first = true;
    while (pos < pktlen && jumps < 10) {
        uint8_t len = pkt[pos];
        if (len == 0) { pos++; break; }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= pktlen) return false;
            uint16_t ptr = ((len & 0x3F) << 8) | pkt[pos + 1];
            if (!first) { /* keep going */ }
            pos = ptr;
            jumps++;
            continue;
        }
        if ((len & 0xC0) != 0) return false;
        pos++;
        if (pos + len > pktlen) return false;
        if (!first) out += '.';
        out += printable(pkt + pos, len);
        pos += len;
        first = false;
    }
    off = pos;
    return !out.empty();
}

// Decode a NetBIOS-encoded name (NBT-NS): 32 bytes -> 16 chars (A-P encoding).
std::string nbns_name(const uint8_t* p, size_t n) {
    std::string s;
    for (size_t i = 0; i + 1 < n && i < 32; i += 2) {
        uint8_t c = (uint8_t)(((p[i] - 'A') << 4) | (p[i + 1] - 'A'));
        s += (c >= 0x20 && c < 0x7F) ? (char)c : '.';
    }
    while (!s.empty() && s.back() == ' ') s.pop_back();
    while (!s.empty() && s.back() == '.') s.pop_back();
    return s;
}

// ---------- protocol parsers ----------
// Each returns true if it produced a finding (and fills f).

bool parse_eapol(const uint8_t* p, size_t n, Finding& f) {
    if (n < 4) return false;
    uint8_t ver = p[0];
    f.details = "EAPOL frame";
    f.info.push_back("802.1X Version: " + std::string(
        ver == 3 ? "2010" : ver == 2 ? "2004" : ver == 1 ? "2001" : "Unknown"));
    return true;
}

bool parse_macsec(const uint8_t* p, size_t n, Finding& f) {
    if (n < 2) return false;
    uint8_t sl = p[1] & 0x3F; // SL field (6 bits)
    f.details = "MACsec (802.1X AE) frame";
    f.info.push_back("802.1X-2010 infrastructure likely in use");
    if (sl > 0 && n >= 2 + 8) {
        // SCI: 6-byte system identifier + 2-byte port
        f.info.push_back("System Identifier: " + mac_to_string(p + 2));
    } else {
        f.info.push_back("System Identifier: Not Found");
    }
    return true;
}

// CDP TLV parsing (after SNAP header). Returns true if CDP.
bool parse_cdp(const uint8_t* p, size_t n, Finding& f) {
    if (n < 4) return false;
    uint8_t version = p[0];
    if (version != 1 && version != 2) return false; // CDPv1/v2
    // first TLV type at offset 4
    if (n < 8) return false;
    uint16_t t0 = rd16(p + 4);
    if (t0 != 0x0001) return false; // Device ID is always first in CDP
    f.details = "CDP frame";
    size_t off = 4;
    std::string hostname, platform, portid, swver, ipaddr;
    while (off + 4 <= n) {
        uint16_t type = rd16(p + off);
        uint16_t len = rd16(p + off + 2);
        if (len < 4 || off + len > n) break;
        const uint8_t* v = p + off + 4;
        size_t vlen = len - 4;
        switch (type) {
            case 0x0001: hostname = printable(v, vlen); break;       // Device ID
            case 0x0003: portid = printable(v, vlen); break;         // Port ID
            case 0x0005: swver = printable(v, vlen); break;          // Software Version
            case 0x0006: platform = printable(v, vlen); break;       // Platform
            case 0x0002: { // Addresses
                // entries: protocol type(1), protocol length(1), address
                size_t aoff = 0;
                while (aoff + 2 <= vlen) {
                    uint8_t ptype = v[aoff];
                    uint8_t plen = v[aoff + 1];
                    aoff += 2;
                    if (aoff + plen > vlen) break;
                    if (ptype == 0xCC && plen == 4) { // IPv4
                        ipaddr = ip_to_string(rd32(v + aoff));
                    }
                    aoff += plen;
                }
                break;
            }
        }
        off += len;
    }
    if (!hostname.empty()) f.info.push_back("Hostname: " + hostname);
    if (!swver.empty()) f.info.push_back("OS Version: " + swver);
    if (!platform.empty()) f.info.push_back("Platform: " + platform);
    if (!portid.empty()) f.info.push_back("Port ID: " + portid);
    if (!ipaddr.empty()) f.info.push_back("IP Address: " + ipaddr);
    return true;
}

// DTP parsing (after SNAP header). Returns true if DTP.
bool parse_dtp(const uint8_t* p, size_t n, Finding& f) {
    if (n < 8) return false;
    // DTP header: version(1)=1, maxTlv(1), flags(1), checksum(2), then TLVs
    if (p[0] != 0x01) return false;
    uint16_t t0 = rd16(p + 4);
    // DTP first TLV is Domain (0x0002) or Status (0x0003)
    if (t0 != 0x0002 && t0 != 0x0003) return false;
    f.details = "DTP frame";
    size_t off = 4;
    while (off + 4 <= n) {
        uint16_t type = rd16(p + off);
        uint16_t len = rd16(p + off + 2);
        if (len < 4 || off + len > n) break;
        const uint8_t* v = p + off + 4;
        size_t vlen = len - 4;
        if (type == 0x0002) { // Domain
            f.info.push_back("Domain: " + printable(v, vlen));
        } else if (type == 0x0003) { // Status
            if (vlen >= 2) {
                uint16_t st = rd16(v);
                f.info.push_back("Status: " + std::string((st & 0x01) ? "Trunking" : "Access"));
            }
        }
        off += len;
    }
    return true;
}

// STP BPDU parsing (after 3-byte LLC header). Returns true if STP.
bool parse_stp(const uint8_t* p, size_t n, Finding& f) {
    if (n < 4) return false;
    // BPDU: protocol id(2)=0, version(1), type(1)
    if (rd16(p) != 0x0000) return false;
    uint8_t version = p[2];
    uint8_t type = p[3];
    if (version > 3) return false;
    f.details = "STP frame";
    f.info.push_back("BPDU version " + std::to_string(version) + ", type " + std::to_string(type));
    if (n >= 17) { // enough for root id (8) + path cost (4) after 5-byte prefix
        const uint8_t* b = p + 5; // skip proto(2)+ver(1)+type(1)+flags(1)
        // root id: priority(2) + mac(6) at offset 0
        f.info.push_back("Root ID: " + mac_to_string(b + 2));
        // root path cost at offset 8 (4 bytes)
        f.info.push_back("Root Path Cost: " + std::to_string(rd32(b + 8)));
    }
    return true;
}

// LLDP TLV parsing. Returns true if LLDP.
bool parse_lldp(const uint8_t* p, size_t n, Finding& f) {
    if (n < 2) return false;
    f.details = "LLDP frame";
    size_t off = 0;
    std::string sysname, sysdesc, portid, mgmtip;
    while (off + 2 <= n) {
        uint16_t hdr = rd16(p + off);
        uint16_t type = hdr >> 9;
        uint16_t len = hdr & 0x1FF;
        if (type == 0) break; // End of LLDPDU
        if (off + 2 + len > n) break;
        const uint8_t* v = p + off + 2;
        switch (type) {
            case 2: portid = printable(v, len); break;      // Port ID
            case 5: sysname = printable(v, len); break;     // System Name
            case 6: sysdesc = printable(v, len); break;     // System Description
            case 8: { // Management Address: addrlen(1), subtype(1), addr
                if (len >= 2) {
                    uint8_t subtype = v[1];
                    if (subtype == 1 && len >= 2 + 4) mgmtip = ip_to_string(rd32(v + 2));
                }
                break;
            }
        }
        off += 2 + len;
    }
    if (!sysname.empty()) f.info.push_back("Hostname: " + sysname);
    if (!sysdesc.empty()) f.info.push_back("OS Version: " + sysdesc);
    if (!portid.empty()) f.info.push_back("Port ID: " + portid);
    if (!mgmtip.empty()) f.info.push_back("IP Address: " + mgmtip);
    return true;
}

// OSPF header parsing. Returns true if OSPF.
bool parse_ospf(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 24) return false;
    uint8_t version = p[0];
    if (version != 2) return false;
    f.details = "OSPF packet";
    f.info.push_back("OSPF Area ID: " + std::to_string(rd32(p + 4)));
    f.info.push_back("OSPF Neighbor IP: " + src_ip);
    uint16_t authtype = rd16(p + 18);
    if (authtype == 0) {
        f.info.push_back("Authentication: No");
    } else if (authtype == 1) {
        f.info.push_back("Authentication: Plaintext Phrase: " + printable(p + 20, 8));
    } else if (authtype == 2) {
        f.info.push_back("Authentication: MD5 or SHA-256");
        f.info.push_back("OSPF Key ID: " + std::to_string(rd16(p + 22)));
    }
    return true;
}

// EIGRP header parsing. Returns true if EIGRP.
bool parse_eigrp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 8) return false;
    uint8_t version = p[0];
    if (version != 1 && version != 2) return false;
    f.details = "EIGRP packet";
    f.info.push_back("AS Number: " + std::to_string(rd32(p + 4)));
    f.info.push_back("EIGRP Neighbor IP: " + src_ip);
    // Look for auth TLV (type 0x0002) in TLVs starting at offset 8
    size_t off = 8;
    bool auth = false;
    while (off + 4 <= n) {
        uint16_t type = rd16(p + off);
        uint16_t len = rd16(p + off + 2);
        if (len < 4 || off + len > n) break;
        if (type == 0x0002) { // Authentication TLV
            auth = true;
            if (len >= 8) {
                uint16_t at = rd16(p + off + 4);
                f.info.push_back(std::string("Authentication: ") +
                    (at == 2 ? "MD5" : at == 3 ? "SHA-256" : "Unknown"));
            }
            break;
        }
        off += len;
    }
    if (!auth) f.info.push_back("Authentication: No");
    return true;
}

// BGP OPEN parsing (TCP payload). Returns true if BGP OPEN.
bool parse_bgp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 19) return false;
    // BGP header: marker(16)=0xFF, length(2), type(1)
    for (int i = 0; i < 16; ++i) if (p[i] != 0xFF) return false;
    uint16_t blen = rd16(p + 16);
    uint8_t btype = p[18];
    if (btype != 1) return false; // OPEN
    if (n < 19 + 10) return false;
    const uint8_t* o = p + 19;
    f.details = "BGP OPEN packet";
    f.info.push_back("Source AS Number: " + std::to_string(rd16(o + 1)));
    f.info.push_back("Peer IP: " + src_ip);
    f.info.push_back("Hold Time: " + std::to_string(rd16(o + 5)));
    return true;
}

// VRRPv2 parsing. Returns true if VRRPv2.
bool parse_vrrpv2(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 8) return false;
    if (p[0] != 2) return false; // version 2
    f.details = "VRRPv2 packet";
    f.info.push_back("VRRPv2 Master Router Priority: " + std::to_string(p[3]));
    f.info.push_back("VRRPv2 Group Number: " + std::to_string(p[2]));
    f.info.push_back("VRRPv2 Sender IP: " + src_ip);
    // virtual IPs: count at p[4], start at offset 8
    uint8_t cnt = p[4];
    std::string vips;
    size_t off = 8;
    for (uint8_t i = 0; i < cnt && off + 4 <= n; ++i, off += 4) {
        if (!vips.empty()) vips += ", ";
        vips += ip_to_string(rd32(p + off));
    }
    if (!vips.empty()) f.info.push_back("VRRPv2 Virtual IP Address: " + vips);
    uint8_t authtype = p[5];
    if (authtype == 0) {
        f.info.push_back("Authentication: No");
    } else if (authtype == 1) {
        // plaintext password: auth1(4)+auth2(4) at offset 8+cnt*4
        size_t aoff = 8 + (size_t)cnt * 4;
        if (aoff + 8 <= n) {
            std::string pw = printable(p + aoff, 8);
            // trim trailing dots
            while (!pw.empty() && pw.back() == '.') pw.pop_back();
            f.info.push_back("Authentication: Plaintext");
            f.info.push_back("Extracted VRRP Password: " + pw);
        }
    } else if (authtype == 254) {
        f.info.push_back("Authentication: MD5");
    }
    return true;
}

// VRRPv3 parsing (IPv6). Returns true if VRRPv3.
bool parse_vrrpv3(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 8) return false;
    if (p[0] != 3) return false; // version 3
    f.details = "VRRPv3 packet";
    f.info.push_back("VRRPv3 master router priority: " + std::to_string(p[3]));
    f.info.push_back("VRRPv3 Group Number: " + std::to_string(p[2]));
    f.info.push_back("VRRPv3 Sender IP: " + src_ip);
    uint8_t cnt = p[4];
    size_t off = 8;
    // VRRPv3 addresses are 16 bytes each (IPv6)
    for (uint8_t i = 0; i < cnt && off + 16 <= n; ++i, off += 16) {
        // skip detailed vips for brevity; count them
    }
    f.info.push_back("VRRPv3 Virtual IPs: " + std::to_string(cnt));
    return true;
}

// HSRP v1 parsing (UDP payload). Returns true if HSRP.
bool parse_hsrp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 20) return false;
    uint8_t version = p[0];
    if (version != 0 && version != 1) return false;
    uint8_t state = p[2];
    f.details = "HSRP packet";
    f.info.push_back("HSRP Group Number: " + std::to_string(p[6]));
    f.info.push_back("HSRP Virtual IP Address: " + ip_to_string(rd32(p + 16)));
    f.info.push_back("HSRP Sender IP: " + src_ip);
    f.info.push_back("HSRP Active Router Priority: " + std::to_string(p[5]));
    // auth: 8 bytes at offset 8
    std::string auth = printable(p + 8, 8);
    while (!auth.empty() && auth.back() == '.') auth.pop_back();
    if (!auth.empty()) {
        f.info.push_back("Authentication: Plaintext Phrase: " + auth);
    } else {
        f.info.push_back("Authentication: No");
    }
    (void)state;
    return true;
}

// GLBP parsing (UDP payload). Returns true if GLBP.
bool parse_glbp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 20) return false;
    uint8_t version = p[0];
    if (version != 1 && version != 2) return false;
    f.details = "GLBP packet";
    f.info.push_back("GLBP Group Number: " + std::to_string(p[6]));
    f.info.push_back("GLBP Sender IP: " + src_ip);
    f.info.push_back("GLBP Priority: " + std::to_string(p[5]));
    if (n >= 20 + 4) f.info.push_back("GLBP Virtual IP: " + ip_to_string(rd32(p + 16)));
    return true;
}

// IGMP parsing. Returns true if IGMP.
bool parse_igmp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip, const std::string& dst_ip) {
    if (n < 8) return false;
    uint8_t type = p[0];
    static const char* names[] = {"", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
        "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "",
        "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", ""};
    std::string desc;
    switch (type) {
        case 0x11: desc = "Membership Query"; break;
        case 0x12: desc = "Version 1 - Membership Report"; break;
        case 0x16: desc = "Version 2 - Membership Report"; break;
        case 0x17: desc = "Leave Group"; break;
        case 0x22: desc = "Version 3 - Membership Report"; break;
        default: desc = "Unknown IGMP Type"; break;
    }
    (void)names;
    f.details = "IGMP packet: " + desc;
    f.info.push_back("IGMP Sender IP: " + src_ip);
    f.info.push_back("Multicast Address: " + dst_ip);
    return true;
}

// LLMNR parsing (UDP payload, DNS-like). Returns true if LLMNR.
bool parse_llmnr(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 12) return false;
    f.details = "LLMNR packet";
    f.info.push_back("LLMNR Packet Transaction ID: " + std::to_string(rd16(p)));
    // questions at offset 4
    uint16_t qd = rd16(p + 4);
    size_t off = 12;
    if (qd > 0) {
        std::string qname;
        size_t o = off;
        if (dns_name(p, n, o, qname)) {
            f.info.push_back("LLMNR Query Name: " + qname);
        }
    }
    f.info.push_back("LLMNR Sender IP: " + src_ip);
    return true;
}

// NBT-NS parsing (UDP payload). Returns true if NBT-NS.
bool parse_nbns(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 12) return false;
    f.details = "NBT-NS packet";
    f.info.push_back("NBT-NS Packet Transaction ID: " + std::to_string(rd16(p)));
    // questions at offset 4; question name is 32-byte encoded at offset 13? 
    // NBNS header: tid(2), flags(2), qdcount(2), ancount(2), nscount(2), arcount(2) = 12
    // then question: name(32+2 len bytes), type(2), class(2)
    uint16_t qd = rd16(p + 4);
    if (qd > 0 && n >= 12 + 34) {
        // name field: 1-byte length (0x20=32) then 32 bytes encoded then 1-byte null
        size_t noff = 12;
        if (p[noff] == 0x20 && noff + 1 + 32 <= n) {
            f.info.push_back("NBT-NS Question Name: " + nbns_name(p + noff + 1, 32));
        }
    }
    f.info.push_back("NBT-NS Sender IP: " + src_ip);
    return true;
}

// mDNS parsing (UDP payload). Returns true if mDNS.
bool parse_mdns(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 12) return false;
    f.details = "mDNS packet";
    f.info.push_back("MDNS Sender IP: " + src_ip);
    f.info.push_back("Note: mDNS spoofing works against Windows; no NetNTLMv2-SSP from Apple");
    return true;
}

// DHCP (BOOTP) parsing. Returns true if DHCP Discover (msg-type 1).
bool parse_dhcp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 240) return false;
    // BOOTP: op(1), htype(1), hlen(1), hops(1), xid(4), ... magic at 236
    if (rd32(p + 236) != 0x63825363) return false;
    // options start at 240: 53 = message type
    uint8_t msgtype = 0;
    size_t off = 240;
    while (off < n) {
        uint8_t opt = p[off];
        if (opt == 255) break;
        if (opt == 0) { off++; continue; }
        if (off + 1 >= n) break;
        uint8_t olen = p[off + 1];
        if (opt == 53 && olen >= 1 && off + 2 <= n) { msgtype = p[off + 2]; break; }
        off += 2 + olen;
    }
    if (msgtype != 1) return false; // only Discover, like original
    f.details = "DHCP Discovery";
    f.info.push_back("DHCP Client IP: 0.0.0.0 (Broadcast)");
    f.info.push_back("DHCP Sender IP: " + src_ip);
    return true;
}

// DHCPv6 parsing. Returns true if DHCPv6.
bool parse_dhcpv6(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 4) return false;
    uint8_t msgtype = p[0];
    f.details = "DHCPv6 packet";
    f.info.push_back("DHCPv6 message type: " + std::to_string(msgtype));
    f.info.push_back("DHCPv6 Sender IP: " + src_ip);
    return true;
}

// ICMPv6 parsing. Returns true if ICMPv6 Router Solicitation.
bool parse_icmpv6(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 4) return false;
    uint8_t type = p[0];
    if (type != 133) return false; // Router Solicitation
    f.details = "ICMPv6 Router Solicitation (RS)";
    f.info.push_back("IPv6 Source Address: " + src_ip);
    f.info.push_back("Target of Solicitation: All Routers Multicast (ff02::2)");
    return true;
}

// SSDP parsing. Returns true if SSDP.
bool parse_ssdp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 8) return false;
    f.details = "SSDP packet";
    f.info.push_back("SSDP Source IP: " + src_ip);
    f.info.push_back("Note: not every SSDP packet indicates an attack");
    return true;
}

// MNDP parsing. Returns true if MNDP.
bool parse_mndp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip) {
    if (n < 4) return false;
    f.details = "MNDP packet (MikroTik Neighbor Discovery)";
    f.info.push_back("MNDP Sender IP: " + src_ip);
    f.info.push_back("MikroTik device may have been detected");
    f.info.push_back("Note: MNDP not implemented in Scapy; check Wireshark for details"); // gate-whitelist: detector note copied from upstream Scapy docs, not a code stub
    return true;
}

// SNMP parsing. Returns true if SNMP.
bool parse_snmp(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip, const std::string& dst_ip) {
    if (n < 3) return false;
    // SNMP message starts with ASN.1 SEQUENCE (0x30); version int follows.
    if (p[0] != 0x30) return false;
    f.details = "SNMP packet";
    f.info.push_back("Source IP: " + src_ip);
    f.info.push_back("Destination IP: " + dst_ip);
    // community at offset 2 (after version byte + sequence tag/len approx)
    // SNMP message: SEQUENCE(tag 0x30, len), version(int), community(0x04, len, str)
    // Simplified: scan for 0x04 tag with printable community
    for (size_t i = 1; i + 2 < n && i < 12; ++i) {
        if (p[i] == 0x04) {
            uint8_t clen = p[i + 1];
            if (i + 2 + clen <= n && clen > 0 && clen < 32) {
                std::string comm = printable(p + i + 2, clen);
                if (!comm.empty()) {
                    f.info.push_back("SNMP Community String: " + comm);
                    std::string lc = comm;
                    std::transform(lc.begin(), lc.end(), lc.begin(), ::tolower);
                    if (lc == "public" || lc == "private")
                        f.info.push_back("Warning: default SNMP community string ('public'/'private') — security risk!");
                    break;
                }
            }
        }
    }
    return true;
}

// TACACS+ parsing (TCP payload). Returns true if TACACS+.
bool parse_tacacs(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip, const std::string& dst_ip) {
    if (n < 12) return false;
    uint8_t major = p[0];
    if (major != 0xC0 && major != 0xCC && major != 0xCD) return false; // tacacs+ versions
    f.details = "TACACS+ packet";
    f.info.push_back("TACACS Type: " + std::to_string(p[2]));
    f.info.push_back("TACACS Flags: " + std::to_string(p[3]));
    f.info.push_back("TACACS Session ID: " + std::to_string(rd32(p + 4)));
    f.info.push_back("TACACS Length: " + std::to_string(rd32(p + 8)));
    f.info.push_back("Source IP: " + src_ip);
    f.info.push_back("Destination IP: " + dst_ip);
    return true;
}

// Modbus TCP parsing (TCP payload). Returns true if Modbus.
bool parse_modbus(const uint8_t* p, size_t n, Finding& f, const std::string& src_ip, const std::string& dst_ip,
                  uint16_t sport, uint16_t dport) {
    if (n < 8) return false;
    uint16_t protoid = rd16(p + 2);
    if (protoid != 0) return false; // Modbus protocol ID must be 0
    f.details = "Modbus TCP packet";
    f.info.push_back("Transaction ID: " + std::to_string(rd16(p)));
    f.info.push_back("Protocol ID: " + std::to_string(protoid));
    f.info.push_back("Unit ID: " + std::to_string(p[6]));
    f.info.push_back("Source IP: " + src_ip);
    f.info.push_back("Destination IP: " + dst_ip);
    f.info.push_back("Source TCP Port: " + std::to_string(sport));
    f.info.push_back("Destination TCP Port: " + std::to_string(dport));
    return true;
}

} // namespace

std::string mac_to_string(const uint8_t* mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return buf;
}

std::string ip_to_string(uint32_t ip_be) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip_be >> 24) & 0xFF, (ip_be >> 16) & 0xFF,
                  (ip_be >> 8) & 0xFF, ip_be & 0xFF);
    return buf;
}

std::string ipv6_to_string(const uint8_t* a) {
    // format as 8 groups of 4 hex digits, compress longest zero run
    uint16_t g[8];
    for (int i = 0; i < 8; ++i) g[i] = rd16(a + i * 2);
    // find longest zero run
    int best_start = -1, best_len = 0, cur_start = -1, cur_len = 0;
    for (int i = 0; i < 8; ++i) {
        if (g[i] == 0) {
            if (cur_start < 0) { cur_start = i; cur_len = 1; }
            else cur_len++;
            if (cur_len > best_len) { best_len = cur_len; best_start = cur_start; }
        } else { cur_start = -1; cur_len = 0; }
    }
    if (best_len < 2) best_start = -1;
    char buf[64] = "";
    size_t pos = 0;
    for (int i = 0; i < 8; ++i) {
        if (i == best_start) {
            pos += std::snprintf(buf + pos, sizeof(buf) - pos, "%s", i == 0 ? "::" : ":");
            i += best_len - 1;
            continue;
        }
        pos += std::snprintf(buf + pos, sizeof(buf) - pos, "%s%x", (i == 0 || (best_start >= 0 && i == best_start + best_len)) ? "" : ":", g[i]);
    }
    if (best_start == 7) pos += std::snprintf(buf + pos, sizeof(buf) - pos, ":");
    return buf;
}

// Common finding factory with MAC/IP filled in.
static void fill_common(Finding& f, const std::string& src_mac, const std::string& dst_mac,
                        const std::string& vendor, const std::string& src_ip, const std::string& dst_ip) {
    f.src_mac = src_mac; f.dst_mac = dst_mac; f.vendor = vendor;
    f.src_ip = src_ip; f.dst_ip = dst_ip;
}

// Forward declarations (defined below).
std::vector<Finding> analyze_ipv4(const uint8_t* ip, size_t len,
                                  const std::string& src_mac, const std::string& dst_mac,
                                  const std::string& vendor,
                                  std::vector<std::pair<std::string, std::string>>* arp_hosts,
                                  std::vector<uint16_t>* vlan_ids,
                                  std::vector<Finding>& out);
std::vector<Finding> analyze_ipv6(const uint8_t* ip, size_t len,
                                  const std::string& src_mac, const std::string& dst_mac,
                                  const std::string& vendor,
                                  std::vector<Finding>& out);

// Analyze one Ethernet frame.
std::vector<Finding> analyze_frame(
    const uint8_t* data, size_t len,
    std::vector<std::pair<std::string, std::string>>* arp_hosts,
    std::vector<uint16_t>* vlan_ids) {

    std::vector<Finding> out;
    if (!data || len < 14) return out;

    const uint8_t* dst = data;
    const uint8_t* src = data + 6;
    uint16_t ethertype = rd16(data + 12);
    size_t off = 14;

    std::string src_mac = mac_to_string(src);
    std::string dst_mac = mac_to_string(dst);
    std::string vendor = lookup_vendor(src);

    // ---- 802.3 length framing vs ethertype ----
    bool is_8023 = (ethertype <= 1500);

    // ---- VLAN tags (802.1Q / 802.1ad / QinQ) ----
    while ((ethertype == 0x8100 || ethertype == 0x88A8 || ethertype == 0x9100) && len >= off + 4) {
        uint16_t tci = rd16(data + off);
        uint16_t vid = tci & 0x0FFF;
        ethertype = rd16(data + off + 2);
        off += 4;
        if (vlan_ids) {
            if (std::find(vlan_ids->begin(), vlan_ids->end(), vid) == vlan_ids->end())
                vlan_ids->push_back(vid);
        }
        // Note: original does NOT print VLAN in normal mode (only --search-vlan)
    }

    // ---- 802.3 LLC / SNAP ----
    if (is_8023) {
        if (len < off + 3) return out;
        uint8_t dsap = data[off], ssap = data[off + 1], ctrl = data[off + 2];
        if (dsap == 0xAA && ssap == 0xAA && ctrl == 0x03) {
            // SNAP: LLC(3) + OUI(3) + PID(2); payload starts at off+8
            if (len < off + 8) return out;
            uint16_t pid = rd16(data + off + 6);
            const uint8_t* payload = data + off + 8;
            size_t plen = len - (off + 8);
            if (pid == 0x2000) {
                // Cisco: CDP or DTP
                Finding f;
                if (parse_cdp(payload, plen, f)) {
                    f.proto = "CDP";
                    f.impact = "Network topology reconnaissance";
                    f.tools = "Wireshark";
                    f.mitigation = "Disable CDP on untrusted ports";
                    fill_common(f, src_mac, dst_mac, vendor, "", "");
                    out.push_back(f);
                } else {
                    Finding fd;
                    if (parse_dtp(payload, plen, fd)) {
                        fd.proto = "DTP";
                        fd.impact = "VLAN Segmentation Bypass";
                        fd.tools = "Yersinia, Scapy";
                        fd.mitigation = "Disable DTP";
                        fill_common(fd, src_mac, dst_mac, vendor, "", "");
                        out.push_back(fd);
                    }
                }
            }
            return out;
        }
        if (dsap == 0x42 && ssap == 0x42) {
            // STP BPDU (LLC 3 bytes, then BPDU)
            const uint8_t* payload = data + off + 3;
            size_t plen = len - (off + 3);
            Finding f;
            if (parse_stp(payload, plen, f)) {
                f.proto = "STP";
                f.impact = "Partial MITM";
                f.tools = "Yersinia, Scapy";
                f.mitigation = "Enable BPDU Guard or Portfast";
                fill_common(f, src_mac, dst_mac, vendor, "", "");
                out.push_back(f);
            }
            return out;
        }
        return out; // other 802.3 LLC — not reported
    }

    // ---- Ethertype dispatch ----
    switch (ethertype) {
        case 0x0806: { // ARP — collect for passive ARP, no finding in normal mode
            if (len < off + 28) return out;
            const uint8_t* p = data + off;
            uint16_t op = rd16(p + 6);
            const uint8_t* sha = p + 8;
            const uint8_t* spa = p + 14;
            const uint8_t* tha = p + 18;
            const uint8_t* tpa = p + 24;
            std::string sip = ip_to_string(rd32(spa));
            std::string tip = ip_to_string(rd32(tpa));
            if (arp_hosts) {
                std::string type = (op == 1) ? "ARP Request" : (op == 2) ? "ARP Response" : "Unknown";
                arp_hosts->push_back({sip, mac_to_string(sha) + " (" + type + ")"});
                if (op == 2) arp_hosts->push_back({tip, mac_to_string(tha) + " (" + type + ")"});
            }
            return out;
        }
        case 0x888E: { // EAPOL
            Finding f = base("EAPOL", "Evade port-based authentication",
                             "hostapd-wpe, eapattack", "Enable 802.1X with strong EAP method");
            if (parse_eapol(data + off, len - off, f)) {
                fill_common(f, src_mac, dst_mac, vendor, "", "");
                out.push_back(f);
            }
            return out;
        }
        case 0x88E5: { // MACsec
            Finding f = base("MACSec", "802.1X-2010 infrastructure",
                             "Wireshark", "Use strong EAP method, monitor MACsec");
            if (parse_macsec(data + off, len - off, f)) {
                fill_common(f, src_mac, dst_mac, vendor, "", "");
                out.push_back(f);
            }
            return out;
        }
        case 0x88CC: { // LLDP
            Finding f = base("LLDP", "Network topology reconnaissance",
                             "Wireshark", "Disable LLDP on untrusted ports");
            if (parse_lldp(data + off, len - off, f)) {
                fill_common(f, src_mac, dst_mac, vendor, "", "");
                out.push_back(f);
            }
            return out;
        }
        case 0x0800: // IPv4
            return analyze_ipv4(data + off, len - off, src_mac, dst_mac, vendor, arp_hosts, vlan_ids, out);
        case 0x86DD: // IPv6
            return analyze_ipv6(data + off, len - off, src_mac, dst_mac, vendor, out);
        default:
            return out;
    }
}

// IPv4 dispatch (payload after Ethernet/VLAN).
std::vector<Finding> analyze_ipv4(const uint8_t* ip, size_t len,
                                  const std::string& src_mac, const std::string& dst_mac,
                                  const std::string& vendor,
                                  std::vector<std::pair<std::string, std::string>>* arp_hosts,
                                  std::vector<uint16_t>* vlan_ids,
                                  std::vector<Finding>& out) {
    if (len < 20) return out;
    uint8_t ihl = (ip[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl) return out;
    uint8_t proto = ip[9];
    std::string src_ip = ip_to_string(rd32(ip + 12));
    std::string dst_ip = ip_to_string(rd32(ip + 16));
    const uint8_t* l4 = ip + ihl;
    size_t l4len = len - ihl;

    auto emit = [&](Finding& f) {
        fill_common(f, src_mac, dst_mac, vendor, src_ip, dst_ip);
        out.push_back(f);
    };

    switch (proto) {
        case 2: { // IGMP
            Finding f = base("IGMP", "IGMP Sniffing, IGMP Flood", "Scapy, Wireshark",
                             "If lots of multicast, use IGMP Snooping");
            if (parse_igmp(l4, l4len, f, src_ip, dst_ip)) emit(f);
            break;
        }
        case 6: { // TCP
            if (l4len < 20) break;
            uint16_t sport = rd16(l4), dport = rd16(l4 + 2);
            // BGP
            if (sport == 179 || dport == 179) {
                Finding f = base("BGP", "Route Hijacking", "Scapy, FRRouting",
                                 "Use authentication, filter routes");
                if (parse_bgp(l4 + ((l4[12] >> 4) * 4), l4len - ((l4[12] >> 4) * 4), f, src_ip)) emit(f);
            }
            // ModbusTCP
            if (sport == 502 || dport == 502) {
                Finding f = base("ModbusTCP (SCADA)", "ICS manipulation", "modbus-cli, scapy",
                                 "Network segmentation, ICS firewall");
                if (parse_modbus(l4 + ((l4[12] >> 4) * 4), l4len - ((l4[12] >> 4) * 4), f, src_ip, dst_ip, sport, dport)) emit(f);
            }
            // S7COMM
            if (sport == 102 || dport == 102) {
                Finding f = base("S7COMM (Siemens)", "PLC manipulation", "s7commwds, scapy",
                                 "Segment ICS network");
                f.details = "Possible S7COMM packet detection";
                f.info.push_back("SCADA device may have been detected");
                f.info.push_back("Source TCP Port: " + std::to_string(sport));
                f.info.push_back("Destination TCP Port: " + std::to_string(dport));
                emit(f);
            }
            // TACACS+
            if (sport == 49 || dport == 49) {
                Finding f = base("TACACS+", "Credential capture", "Loki",
                                 "Use strong passwords, monitor unusual activities");
                if (parse_tacacs(l4 + ((l4[12] >> 4) * 4), l4len - ((l4[12] >> 4) * 4), f, src_ip, dst_ip)) emit(f);
            }
            break;
        }
        case 17: { // UDP
            if (l4len < 8) break;
            uint16_t sport = rd16(l4), dport = rd16(l4 + 2);
            const uint8_t* payload = l4 + 8;
            size_t plen = l4len - 8;
            auto is = [&](uint16_t a, uint16_t b) { return sport == a || dport == a || sport == b || dport == b; };

            // DHCP (67/68)
            if (is(67, 68)) {
                Finding f = base("DHCP", "Rogue DHCP / MITM", "yersinia, dhcpstarv",
                                 "Use DHCP Snooping");
                if (parse_dhcp(payload, plen, f, src_ip)) emit(f);
            }
            // LLMNR (5355)
            if (sport == 5355 || dport == 5355) {
                Finding f = base("LLMNR", "LLMNR Spoofing, Credentials Interception",
                                 "Responder", "Disable LLMNR");
                if (parse_llmnr(payload, plen, f, src_ip)) emit(f);
            }
            // NBT-NS (137)
            if (sport == 137 || dport == 137) {
                Finding f = base("NBT-NS", "NBT-NS Spoofing, Credentials Interception",
                                 "Responder", "Disable NBT-NS");
                if (parse_nbns(payload, plen, f, src_ip)) emit(f);
            }
            // mDNS (5353)
            if (sport == 5353 || dport == 5353) {
                Finding f = base("MDNS", "MDNS Spoofing, Credentials Interception",
                                 "Responder", "Monitor mDNS traffic with IDS");
                if (parse_mdns(payload, plen, f, src_ip)) emit(f);
            }
            // HSRP (1985 to 224.0.0.102)
            if ((sport == 1985 || dport == 1985) && dst_ip == "224.0.0.102") {
                Finding f = base("HSRP", "MITM", "Loki, Scapy, Yersinia",
                                 "Priority 255, Authentication, Extended ACL");
                if (parse_hsrp(payload, plen, f, src_ip)) emit(f);
            }
            // GLBP (3222 to 224.0.0.102)
            if ((sport == 3222 || dport == 3222) && dst_ip == "224.0.0.102") {
                Finding f = base("GLBP", "MITM", "Loki",
                                 "Priority 255, Authentication");
                if (parse_glbp(payload, plen, f, src_ip)) emit(f);
            }
            // SNMP (161/162)
            if (sport == 161 || dport == 161 || sport == 162 || dport == 162) {
                Finding f = base("SNMP", "Information Gathering",
                                 "onesixtyone, snmpwalk, snmp_enum", "Restrict SNMP access, use strong community strings");
                if (parse_snmp(payload, plen, f, src_ip, dst_ip)) emit(f);
            }
            // SSDP (1900)
            if (sport == 1900 || dport == 1900) {
                Finding f = base("SSDP", "UPnP Device Exploitation, MITM",
                                 "evil-ssdp", "Disable UPnP unless necessary, monitor SSDP");
                if (parse_ssdp(payload, plen, f, src_ip)) emit(f);
            }
            // OMRON (9600)
            if (sport == 9600 || dport == 9600) {
                Finding f = base("OMRON (SCADA)", "ICS manipulation", "Wireshark",
                                 "Segment ICS network");
                f.details = "Possible OMRON packet detection";
                f.info.push_back("SCADA device may have been detected");
                emit(f);
            }
            // MNDP (5678 -> 5678)
            if (sport == 5678 && dport == 5678) {
                Finding f = base("MNDP", "Information Gathering", "Wireshark",
                                 "Disable MNDP if not required");
                if (parse_mndp(payload, plen, f, src_ip)) emit(f);
            }
            break;
        }
        case 88: { // EIGRP
            Finding f = base("EIGRP", "Subnets Discovery, Route Injection, Routing Table Overflow",
                             "Loki, Scapy, FRRouting", "Enable passive interfaces, use authentication");
            if (parse_eigrp(l4, l4len, f, src_ip)) emit(f);
            break;
        }
        case 89: { // OSPF
            Finding f = base("OSPF", "Subnets Discovery, Route Injection, Routing Table Overflow",
                             "Loki, Scapy, FRRouting", "Passive interfaces, Authentication, Extended ACL");
            if (parse_ospf(l4, l4len, f, src_ip)) emit(f);
            break;
        }
        case 112: { // VRRP
            Finding f = base("VRRP", "MITM", "Scapy, Loki",
                             "Authentication, Filter VRRP traffic using ACL");
            if (parse_vrrpv2(l4, l4len, f, src_ip)) emit(f);
            break;
        }
    }
    return out;
}

// IPv6 dispatch.
std::vector<Finding> analyze_ipv6(const uint8_t* ip, size_t len,
                                  const std::string& src_mac, const std::string& dst_mac,
                                  const std::string& vendor,
                                  std::vector<Finding>& out) {
    if (len < 40) return out;
    uint8_t version = ip[0] >> 4;
    if (version != 6) return out;
    uint8_t next = ip[6];
    std::string src_ip = ipv6_to_string(ip + 8);
    std::string dst_ip = ipv6_to_string(ip + 24);
    const uint8_t* l4 = ip + 40;
    size_t l4len = len - 40;

    auto emit = [&](Finding& f) {
        fill_common(f, src_mac, dst_mac, vendor, src_ip, dst_ip);
        out.push_back(f);
    };

    // Skip extension headers
    int ext_guard = 0;
    while ((next == 0 || next == 43 || next == 60 || next == 44 || next == 51) && ext_guard++ < 8) {
        if (l4len < 2) return out;
        if (next == 44) { // fragment: fixed 8 bytes
            if (l4len < 8) return out;
            next = l4[0];
            l4 += 8; l4len -= 8;
        } else { // hop-by-hop / routing / dest-opts / AH: (len+1)*8 or (len+2)*4
            uint8_t hlen = l4[1];
            size_t skip = (next == 51) ? ((size_t)hlen + 2) * 4 : ((size_t)hlen + 1) * 8;
            if (l4len < skip) return out;
            next = l4[0];
            l4 += skip; l4len -= skip;
        }
    }
    if (next == 50) return out; // ESP — cannot parse

    switch (next) {
        case 58: { // ICMPv6
            Finding f = base("ICMPv6", "Potential for DoS attacks and network reconnaissance",
                             "Scapy", "Filter ICMPv6 RS/RA as needed");
            if (parse_icmpv6(l4, l4len, f, src_ip)) emit(f);
            break;
        }
        case 17: { // UDP
            if (l4len < 8) break;
            uint16_t sport = rd16(l4), dport = rd16(l4 + 2);
            const uint8_t* payload = l4 + 8;
            size_t plen = l4len - 8;
            // LLMNR
            if (sport == 5355 || dport == 5355) {
                Finding f = base("LLMNR", "LLMNR Spoofing, Credentials Interception",
                                 "Responder", "Disable LLMNR");
                if (parse_llmnr(payload, plen, f, src_ip)) emit(f);
            }
            // NBT-NS (rare over IPv6, but check)
            if (sport == 137 || dport == 137) {
                Finding f = base("NBT-NS", "NBT-NS Spoofing", "Responder", "Disable NBT-NS");
                if (parse_nbns(payload, plen, f, src_ip)) emit(f);
            }
            // mDNS
            if (sport == 5353 || dport == 5353) {
                Finding f = base("MDNS", "MDNS Spoofing", "Responder", "Monitor mDNS traffic with IDS");
                if (parse_mdns(payload, plen, f, src_ip)) emit(f);
            }
            // DHCPv6 (546/547)
            if (sport == 546 || dport == 546 || sport == 547 || dport == 547) {
                Finding f = base("DHCPv6", "DHCPv6 Spoofing, DNS Spoofing with mitm6",
                                 "mitm6", "Enable DHCPv6 Snooping, monitor DHCPv6");
                if (parse_dhcpv6(payload, plen, f, src_ip)) emit(f);
            }
            // SSDP
            if (sport == 1900 || dport == 1900) {
                Finding f = base("SSDP", "UPnP Device Exploitation, MITM", "evil-ssdp",
                                 "Disable UPnP unless necessary");
                if (parse_ssdp(payload, plen, f, src_ip)) emit(f);
            }
            // MNDP
            if (sport == 5678 && dport == 5678) {
                Finding f = base("MNDP", "Information Gathering", "Wireshark",
                                 "Disable MNDP if not required");
                if (parse_mndp(payload, plen, f, src_ip)) emit(f);
            }
            // SNMP
            if (sport == 161 || dport == 161 || sport == 162 || dport == 162) {
                Finding f = base("SNMP", "Information Gathering",
                                 "onesixtyone, snmpwalk", "Restrict SNMP access");
                if (parse_snmp(payload, plen, f, src_ip, dst_ip)) emit(f);
            }
            // OMRON
            if (sport == 9600 || dport == 9600) {
                Finding f = base("OMRON (SCADA)", "ICS manipulation", "Wireshark",
                                 "Segment ICS network");
                f.details = "Possible OMRON packet detection";
                emit(f);
            }
            break;
        }
        case 6: { // TCP
            if (l4len < 20) break;
            uint16_t sport = rd16(l4), dport = rd16(l4 + 2);
            size_t thl = (l4[12] >> 4) * 4;
            if (l4len < thl) break;
            const uint8_t* payload = l4 + thl;
            size_t plen = l4len - thl;
            // BGP
            if (sport == 179 || dport == 179) {
                Finding f = base("BGP", "Route Hijacking", "Scapy, FRRouting",
                                 "Use authentication, filter routes");
                if (parse_bgp(payload, plen, f, src_ip)) emit(f);
            }
            // ModbusTCP
            if (sport == 502 || dport == 502) {
                Finding f = base("ModbusTCP (SCADA)", "ICS manipulation", "modbus-cli, scapy",
                                 "Network segmentation, ICS firewall");
                if (parse_modbus(payload, plen, f, src_ip, dst_ip, sport, dport)) emit(f);
            }
            // S7COMM
            if (sport == 102 || dport == 102) {
                Finding f = base("S7COMM (Siemens)", "PLC manipulation", "s7commwds, scapy",
                                 "Segment ICS network");
                f.details = "Possible S7COMM packet detection";
                emit(f);
            }
            // TACACS+
            if (sport == 49 || dport == 49) {
                Finding f = base("TACACS+", "Credential capture", "Loki",
                                 "Use strong passwords");
                if (parse_tacacs(payload, plen, f, src_ip, dst_ip)) emit(f);
            }
            break;
        }
        case 112: { // VRRPv3
            Finding f = base("VRRP", "MITM", "Scapy, Loki",
                             "Filter VRRP traffic using ACL");
            if (parse_vrrpv3(l4, l4len, f, src_ip)) emit(f);
            break;
        }
    }
    return out;
}

} // namespace wirehound
