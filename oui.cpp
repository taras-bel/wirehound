// oui.cpp — OUI (vendor) lookup.
//
// Built-in table: full IEEE OUI database (oui.csv snapshot, ~36.8k entries)
// generated into oui_table.inc from the public IEEE registry.
// Plus optional runtime loading of an external OUI
// file which overrides built-in entries.
//
// External file search order: $WIREHOUND_OUI_FILE, ./wirehound_oui.csv, ./oui.csv.
// Accepted line formats:
//   "XX-XX-XX,Vendor Name"   (IEEE oui.csv)
//   "XX:XX:XX,Vendor Name"
//   "XXXXXX,Vendor Name"     (plain hex)
//   "# comment" lines are skipped.

#include "oui.h"
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <fstream>
#include <string>
#include <unordered_map>

namespace wirehound {

namespace {

struct OuiEntry { unsigned char b[3]; const char* vendor; };

// Full IEEE OUI table (generated, do not edit by hand).
static const OuiEntry table[] = {
#include "oui_table.inc"
};

// Lookup map: built-in table + external overrides, keyed by 24-bit prefix.
static std::unordered_map<uint32_t, const char*> db;
static bool db_loaded = false;

uint32_t key_of(const unsigned char* mac) {
    return (uint32_t(mac[0]) << 16) | (uint32_t(mac[1]) << 8) | uint32_t(mac[2]);
}

char* xstrdup(const char* s) {
#ifdef _WIN32
    return _strdup(s);
#else
    return strdup(s);
#endif
}

int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Parse one OUI file line. Returns false if not a valid entry.
bool parse_oui_line(const std::string& line, uint32_t& key, std::string& vendor) {
    size_t start = line.find_first_not_of(" \t\r\n");
    if (start == std::string::npos || line[start] == '#') return false;

    size_t comma = line.find(',', start);
    if (comma == std::string::npos) return false;

    std::string prefix = line.substr(start, comma - start);
    vendor = line.substr(comma + 1);
    size_t vs = vendor.find_first_not_of(" \t\r\n\"");
    size_t ve = vendor.find_last_not_of(" \t\r\n\"");
    if (vs == std::string::npos) return false;
    vendor = vendor.substr(vs, ve - vs + 1);
    if (vendor.empty()) return false;

    unsigned char bytes[3] = {0, 0, 0};
    int nib = 0, byte_idx = 0;
    for (char c : prefix) {
        int v = hexval(c);
        if (v < 0) continue; // skip '-', ':', ' '
        if (nib == 0) { bytes[byte_idx] = (unsigned char)(v << 4); nib = 1; }
        else {
            bytes[byte_idx] |= (unsigned char)v;
            nib = 0;
            if (++byte_idx >= 3) break;
        }
    }
    if (byte_idx < 3 || nib != 0) return false; // need exactly 6 hex digits

    key = (uint32_t(bytes[0]) << 16) | (uint32_t(bytes[1]) << 8) | uint32_t(bytes[2]);
    return true;
}

void load_extra_file(const char* path) {
    std::ifstream in(path);
    if (!in) return;
    std::string line;
    uint32_t key;
    std::string vendor;
    while (std::getline(in, line)) {
        if (parse_oui_line(line, key, vendor))
            db[key] = xstrdup(vendor.c_str()); // external file overrides built-in
    }
}

void ensure_db_loaded() {
    if (db_loaded) return;
    db_loaded = true;

    // 1. Built-in IEEE table.
    db.reserve(40000);
    for (const auto& e : table)
        db[key_of(e.b)] = e.vendor;

    // 2. External file overrides built-in entries.
    const char* env = std::getenv("WIREHOUND_OUI_FILE");
    if (env && *env) {
        load_extra_file(env);
        return;
    }
    if (std::ifstream("wirehound_oui.csv").good()) { load_extra_file("wirehound_oui.csv"); return; }
    if (std::ifstream("oui.csv").good()) load_extra_file("oui.csv");
}

} // anonymous namespace

std::string lookup_vendor(const unsigned char* mac) {
    if (!mac) return "Unknown";

    // Multicast / broadcast short-circuits (not IEEE OUIs).
    if (mac[0] & 0x01) {
        if (mac[0] == 0xFF && mac[1] == 0xFF && mac[2] == 0xFF)
            return "Broadcast";
        if (mac[0] == 0x33 && mac[1] == 0x33) return "IPv6 Multicast";
        if (mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5E) return "IPv4 Multicast";
        if (mac[0] == 0x01 && mac[1] == 0x80 && mac[2] == 0xC2) return "Spanning-Tree / LLDP";
        if (mac[0] == 0x00 && mac[1] == 0x00 && mac[2] == 0x5E) return "IANA (multicast)";
    }

    ensure_db_loaded();
    auto it = db.find(key_of(mac));
    if (it != db.end()) return it->second;
    return "Unknown";
}

} // namespace wirehound
