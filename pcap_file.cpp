// pcap_file.cpp — clean C++ reader/writer for classic pcap and pcapng
// files. No external dependencies (no libpcap). Works on Windows/Linux.
//
// pcapng support (RFC 7942-ish subset): Section Header Blocks (both byte
// orders, repeated sections), Interface Description Blocks, Enhanced
// Packet Blocks and Simple Packet Blocks. Custom/unknown blocks are
// skipped via their total length. The writer emits classic pcap, or
// pcapng when the output path ends in .pcapng.

#include "pcap_file.h"
#include <fstream>
#include <cstring>
#include <cctype>

namespace wirehound {

namespace {

#pragma pack(push, 1)
struct PcapGlobalHeader {
    uint32_t magic;
    uint16_t version_major;
    uint16_t version_minor;
    int32_t  thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};
struct PcapPacketHeader {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};
#pragma pack(pop)

const uint32_t PCAP_MAGIC_LE = 0xA1B2C3D4; // bytes d4 c3 b2 a1 on disk
const uint32_t PCAP_MAGIC_BE = 0xD4C3B2A1;

uint16_t rd16(const uint8_t* p, bool le) {
    return le ? (uint16_t)(p[0] | (p[1] << 8))
              : (uint16_t)((p[0] << 8) | p[1]);
}
uint32_t rd32(const uint8_t* p, bool le) {
    return le ? (uint32_t)(p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24))
              : (uint32_t)(((uint32_t)p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]);
}
void wr16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
void wr32(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

struct Writer {
    std::ofstream out;
    bool pcapng = false;
};

} // namespace

bool read_pcapng(std::ifstream& in, const FrameCallback& cb, std::string& err) {
    bool le = true;                       // current section byte order
    std::vector<uint16_t> if_types;       // linktype per interface (this section)
    bool have_section = false;
    while (true) {
        uint8_t th[8];
        in.read((char*)th, sizeof(th));
        if (in.gcount() == 0) break;      // clean EOF
        if (in.gcount() != 8) { err = "truncated pcapng block header"; return false; }
        // Block type is endian-sensitive except SHB (palindromic).
        uint32_t block_type_le = rd32(th, true);
        bool is_shb = (block_type_le == 0x0A0D0D0Au);
        uint32_t block_type = is_shb ? block_type_le : rd32(th, le);
        uint32_t total_len = rd32(th + 4, le);
        if (!is_shb && !have_section) { err = "pcapng block before any Section Header"; return false; }
        if (total_len < 12 || (total_len % 4) != 0) { err = "invalid pcapng block length"; return false; }
        std::vector<uint8_t> body(total_len - 12);
        in.read((char*)body.data(), body.size());
        if ((size_t)in.gcount() != body.size()) { err = "truncated pcapng block"; return false; }
        uint8_t tail[4];
        in.read((char*)tail, sizeof(tail));
        if (in.gcount() != 4 || rd32(tail, le) != total_len) {
            err = "pcapng block trailing length mismatch";
            return false;
        }
        if (is_shb) {
            if (body.size() < 16) { err = "short pcapng Section Header"; return false; }
            uint32_t bom_le = rd32(body.data(), true);
            if (bom_le == 0x1A2B3C4Du) le = true;
            else if (bom_le == 0x4D3C2B1Au) le = false;
            else { err = "bad pcapng byte-order magic"; return false; }
            if_types.clear();
            have_section = true;
            continue;
        }
        switch (block_type) {
            case 0x00000001u: { // Interface Description Block
                if (!have_section) { err = "IDB before SHB"; return false; }
                if (body.size() < 8) { err = "short pcapng IDB"; return false; }
                uint16_t linktype = rd16(body.data(), le);
                if_types.push_back(linktype);
                break;
            }
            case 0x00000006u: { // Enhanced Packet Block
                if (body.size() < 20) { err = "short pcapng EPB"; return false; }
                uint32_t if_id = rd32(body.data(), le);
                if (if_id >= if_types.size()) { err = "EPB references unknown interface"; return false; }
                if (if_types[if_id] != 1) { err = "unsupported linktype in pcapng interface (need Ethernet=1)"; return false; }
                uint32_t caplen = rd32(body.data() + 12, le);
                size_t padded = ((caplen + 3u) / 4u) * 4u;
                if (20 + padded > body.size()) { err = "truncated pcapng EPB data"; return false; }
                cb(body.data() + 20, caplen);
                break;
            }
            case 0x00000003u: { // Simple Packet Block (uses interface 0)
                if (if_types.empty()) { err = "SPB before any IDB"; return false; }
                if (if_types[0] != 1) { err = "unsupported linktype in pcapng interface (need Ethernet=1)"; return false; }
                if (body.size() < 4) { err = "short pcapng SPB"; return false; }
                uint32_t caplen = rd32(body.data(), le);
                size_t padded = ((caplen + 3u) / 4u) * 4u;
                if (4 + padded > body.size()) { err = "truncated pcapng SPB data"; return false; }
                cb(body.data() + 4, caplen);
                break;
            }
            default:
                break; // skip unknown/custom blocks via total length
        }
    }
    if (!have_section) { err = "no pcapng Section Header found"; return false; }
    return true;
}

bool read_pcap(const std::string& path, const FrameCallback& cb, std::string& err) {
    std::ifstream in(path, std::ios::binary);
    if (!in) { err = "cannot open file: " + path; return false; }

    uint8_t peek[4];
    in.read((char*)peek, sizeof(peek));
    if (in.gcount() != 4) { err = "file too short (no global header)"; return false; }
    in.seekg(0);
    // pcapng Section Header Block type is the palindrome 0x0A0D0D0A
    if (peek[0] == 0x0A && peek[1] == 0x0D && peek[2] == 0x0D && peek[3] == 0x0A) {
        return read_pcapng(in, cb, err);
    }

    uint8_t gh[24];
    in.read((char*)gh, sizeof(gh));
    if (in.gcount() != 24) { err = "file too short (no global header)"; return false; }

    uint32_t magic = rd32(gh, true);
    bool le;
    if (magic == 0xA1B2C3D4u || magic == 0xA1B23C4Du) le = true;   // nanosecond variant
    else if (magic == 0xD4C3B2A1u || magic == 0x4D3CB2A1u) le = false;
    else { err = "not a classic pcap file (bad magic)"; return false; }

    uint32_t network = rd32(gh + 20, le);
    if (network != 1) { err = "unsupported linktype (need Ethernet=1)"; return false; }

    uint8_t ph[16];
    while (in.read((char*)ph, sizeof(ph))) {
        if (in.gcount() != 16) break;
        uint32_t incl = rd32(ph + 8, le);
        if (incl == 0 || incl > 262144) { err = "invalid packet length"; return false; }
        std::vector<uint8_t> data(incl);
        in.read((char*)data.data(), incl);
        if ((size_t)in.gcount() != incl) break;
        cb(data.data(), data.size());
    }
    return true;
}

void* open_pcap_writer(const std::string& path, std::string& err) {
    Writer* w = new Writer();
    w->out.open(path, std::ios::binary | std::ios::trunc);
    if (!w->out) { err = "cannot create file: " + path; delete w; return nullptr; }
    std::string lower = path;
    for (char& c : lower) c = (char)tolower((unsigned char)c);
    w->pcapng = lower.size() >= 7 && lower.compare(lower.size() - 7, 7, ".pcapng") == 0;
    if (w->pcapng) {
        // Section Header Block (little-endian): type, total=32, BOM, ver 1.0, section length -1, options end, trailing total
        uint8_t shb[32] = {0};
        wr32(shb, 0x0A0D0D0Au);
        wr32(shb + 4, 32);
        wr32(shb + 8, 0x1A2B3C4Du);
        wr16(shb + 12, 1); wr16(shb + 14, 0);
        wr32(shb + 16, 0xFFFFFFFFu); wr32(shb + 20, 0xFFFFFFFFu); // section length = -1 (unknown)
        wr16(shb + 24, 0); wr16(shb + 26, 0); // opt_endofopt
        wr32(shb + 28, 32); // trailing total length
        w->out.write((char*)shb, sizeof(shb));
        // Interface Description Block: linktype Ethernet, snaplen 262144
        uint8_t idb[20] = {0};
        wr32(idb, 1); wr32(idb + 4, 20);
        wr16(idb + 8, 1); wr16(idb + 10, 0);
        wr32(idb + 12, 262144);
        wr32(idb + 16, 20);
        w->out.write((char*)idb, sizeof(idb));
        return w;
    }
    uint8_t gh[24] = {0};
    wr32(gh, PCAP_MAGIC_LE);      // little-endian magic bytes d4 c3 b2 a1
    wr16(gh + 4, 2);              // version 2.4
    wr16(gh + 6, 4);
    wr32(gh + 16, 65535);         // snaplen
    wr32(gh + 20, 1);             // Ethernet
    w->out.write((char*)gh, sizeof(gh));
    return w;
}

bool write_pcap_packet(void* handle, const uint8_t* data, size_t len,
                       uint32_t ts_sec, uint32_t ts_usec, std::string& err) {
    if (!handle) { err = "invalid writer handle"; return false; }
    Writer* w = (Writer*)handle;
    if (!w->out) { err = "writer stream closed"; return false; }
    if (w->pcapng) {
        // Enhanced Packet Block: type, total, if_id=0, ts_high, ts_low,
        // caplen, pktlen, data(padded to 4), trailing total
        uint32_t padded = (uint32_t)(((len + 3) / 4) * 4);
        uint32_t total = 12 + 20 + padded;
        uint8_t hdr[28] = {0};
        wr32(hdr, 6);
        wr32(hdr + 4, total);
        wr32(hdr + 8, 0); // interface id
        uint64_t ts = (uint64_t)ts_sec * 1000000ull + ts_usec;
        wr32(hdr + 12, (uint32_t)(ts >> 32));
        wr32(hdr + 16, (uint32_t)(ts & 0xFFFFFFFFu));
        wr32(hdr + 20, (uint32_t)len);
        wr32(hdr + 24, (uint32_t)len);
        w->out.write((char*)hdr, 28);
        w->out.write((const char*)data, len);
        static const uint8_t zeros[4] = {0, 0, 0, 0};
        if (padded > len) w->out.write((const char*)zeros, padded - len);
        uint8_t tail[4];
        wr32(tail, total);
        w->out.write((char*)tail, 4);
        if (!w->out) { err = "write failed"; return false; }
        return true;
    }
    uint8_t ph[16] = {0};
    wr32(ph, ts_sec);
    wr32(ph + 4, ts_usec);
    wr32(ph + 8, (uint32_t)len);
    wr32(ph + 12, (uint32_t)len);
    w->out.write((char*)ph, sizeof(ph));
    w->out.write((char*)data, len);
    if (!w->out) { err = "write failed"; return false; }
    return true;
}

void close_pcap_writer(void* handle) {
    if (handle) {
        Writer* w = (Writer*)handle;
        w->out.close();
        delete w;
    }
}

} // namespace wirehound
