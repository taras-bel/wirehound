// wirehound.cpp — Network Security Sniffer.
//
// Usage:
//   wirehound --interface eth0 [--timer N] [--output file.pcap]
//   wirehound --input file.pcap
//   wirehound --interface eth0 --passive-arp [--timer N]
//   wirehound --interface eth0 --search-vlan [--timer N]
//
// Build (Linux): g++ -std=c++17 -O2 wirehound.cpp pcap_file.cpp protocols.cpp oui.cpp capture.cpp -o wirehound
// Build (Windows): see build_wirehound.ps1 (MSVC)

#include "pcap_file.h"
#include "protocols.h"
#include "capture.h"
#include <iostream>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <algorithm>
#include <chrono>
#include <iomanip>
#include <sstream>
#include <cstring>
#include <fstream>
#include <csignal>
#include <cstdlib>
#ifndef _WIN32
#include <unistd.h>
#endif

using namespace wirehound;

namespace {

void on_sigint(int) {
    capture_stop_flag = 1;
}

void banner() {
    std::cout <<
        "        ___    __\n"
        "       /   |  / /_  ____ _   _____\n"
        "      / /| | / __ \\/ __ \\ | / / _ \\\n"
        "     / ___ |/ /_/ / /_/ / |/ /  __/\n"
        "    /_/  |_/_.___/\\____/|___/\\___/\n\n"
        "    WireHound: Network Security Sniffer\n"
        "    Version: 2.8.1-compatible\n\n";
}

struct Options {
    std::string iface;
    std::string input;
    std::string output;
    int timer = 0;
    bool passive_arp = false;
    bool search_vlan = false;
    std::string json_path;   // --json FILE
    std::string filter;      // --filter SUBSTR
    bool summary = false;    // --summary
};

bool parse_args(int argc, char** argv, Options& o, std::string& err) {
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        auto need_value = [&](const char* opt) -> const char* {
            if (i + 1 >= argc) { err = std::string("option ") + opt + " requires a value"; return nullptr; }
            return argv[++i];
        };
        if (a == "-h" || a == "--help") return false;
        else if (a == "--interface") {
            const char* v = need_value("--interface");
            if (!v) return false;
            o.iface = v;
        }
        else if (a == "--input") {
            const char* v = need_value("--input");
            if (!v) return false;
            o.input = v;
        }
        else if (a == "--output") {
            const char* v = need_value("--output");
            if (!v) return false;
            o.output = v;
        }
        else if (a == "--timer") {
            const char* v = need_value("--timer");
            if (!v) return false;
            o.timer = std::atoi(v);
            if (o.timer < 0) { err = "--timer must be >= 0"; return false; }
        }
        else if (a == "--passive-arp") o.passive_arp = true;
        else if (a == "--search-vlan") o.search_vlan = true;
        else if (a == "--json") {
            const char* v = need_value("--json");
            if (!v) return false;
            o.json_path = v;
        }
        else if (a == "--filter") {
            const char* v = need_value("--filter");
            if (!v) return false;
            o.filter = v;
        }
        else if (a == "--summary") o.summary = true;
        else { err = "Unknown option: " + a; return false; }
    }
    return true;
}

void print_usage() {
    std::cout <<
        "usage: wirehound [-h] [--interface INTERFACE] [--timer TIMER] [--output OUTPUT]\n"
        "             [--input INPUT] [--passive-arp] [--search-vlan]\n"
        "             [--json FILE] [--filter SUBSTR] [--summary]\n\n"
        "  --interface   Interface for traffic listening (Hot mode)\n"
        "  --timer       Capture duration in seconds\n"
        "  --output      Save captured traffic to a pcap file\n"
        "  --input       Analyze an existing pcap file (Cold mode)\n"
        "  --passive-arp Passive host discovery (writes wirehound_passive_arp.txt)\n"
        "  --search-vlan Discover VLAN IDs (writes wirehound_discovered_vlan.txt)\n"
        "  --json        Write findings, ARP hosts and VLANs as JSON\n"
        "  --filter      Only show findings matching this substring\n"
        "  --summary     Print a per-protocol summary at the end\n";
}

std::string timestamp() {
    auto t = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
    char buf[32];
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm);
    return buf;
}

// Global analysis state shared by both modes
struct State {
    std::map<std::string, Finding> findings; // keyed by proto+endpoints+details
    std::map<std::string, std::set<std::string>> arp_hosts; // ip -> {"mac (type)", ...}
    std::map<uint16_t, int> vlan_counts;
    uint64_t frames = 0;
    void* writer = nullptr;
};

void on_frame(const uint8_t* data, size_t len, State& st) {
    st.frames++;
    std::vector<std::pair<std::string, std::string>> arp;
    std::vector<uint16_t> vlans;
    std::vector<Finding> fs = analyze_frame(data, len, &arp, &vlans);

    for (auto& f : fs) {
        // Key includes endpoints so different hosts running the same
        // protocol are not collapsed into one finding.
        std::string key = f.proto + "|" + f.src_ip + "|" + f.dst_ip + "|" +
                          f.src_mac + "|" + f.dst_mac + "|" + f.details;
        st.findings[key] = f;
    }
    for (auto& p : arp) {
        // p.second already looks like "aa:bb:cc:dd:ee:ff (ARP Request)".
        st.arp_hosts[p.first].insert(p.second);
    }
    for (uint16_t v : vlans) st.vlan_counts[v]++;
}

std::string lower(std::string s) {
    for (char& c : s)
        if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
    return s;
}

void print_findings(const State& st, const std::string& filter) {
    if (st.findings.empty()) {
        std::cout << "[*] No known security-relevant protocols detected.\n";
        return;
    }
    std::string needle = lower(filter);
    int shown = 0;
    for (const auto& kv : st.findings) {
        const Finding& f = kv.second;
        if (!needle.empty()) {
            std::string hay = lower(f.proto + " " + f.impact + " " + f.details + " " +
                                   f.src_ip + " " + f.dst_ip + " " + f.vendor);
            if (hay.find(needle) == std::string::npos) continue;
        }
        shown++;
        std::cout << "\n[+] Detected " << f.proto << " Packet\n";
        if (!f.impact.empty()) std::cout << "[*] Attack Impact: " << f.impact << "\n";
        if (!f.tools.empty()) std::cout << "[*] Tools: " << f.tools << "\n";
        if (!f.details.empty()) std::cout << "[*] " << f.details << "\n";
        if (!f.src_ip.empty()) std::cout << "[*] Source IP: " << f.src_ip << "\n";
        if (!f.dst_ip.empty()) std::cout << "[*] Destination IP: " << f.dst_ip << "\n";
        if (!f.src_mac.empty()) std::cout << "[*] Source MAC: " << f.src_mac << "\n";
        if (!f.dst_mac.empty()) std::cout << "[*] Destination MAC: " << f.dst_mac << "\n";
        if (!f.vendor.empty() && f.vendor != "Unknown") std::cout << "[*] Vendor: " << f.vendor << "\n";
        if (!f.mitigation.empty()) std::cout << "[*] Mitigation: " << f.mitigation << "\n";
        for (const auto& line : f.info) std::cout << "[*] " << line << "\n";
    }
    if (shown == 0) std::cout << "[*] No findings match filter '" << filter << "'.\n";
}

std::string json_escape(const std::string& s) {
    std::string o;
    for (char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default: o += c;
        }
    }
    return o;
}

void write_json(const State& st, const std::string& path) {
    std::ofstream out(path);
    if (!out) {
        std::cerr << "[!] cannot write " << path << "\n";
        return;
    }
    out << "{\n  \"frames\": " << st.frames << ",\n  \"findings\": [\n";
    bool first = true;
    for (const auto& kv : st.findings) {
        const Finding& f = kv.second;
        if (!first) out << ",\n";
        first = false;
        out << "    {\"protocol\": \"" << json_escape(f.proto)
            << "\", \"impact\": \"" << json_escape(f.impact)
            << "\", \"tools\": \"" << json_escape(f.tools)
            << "\", \"details\": \"" << json_escape(f.details)
            << "\", \"src_ip\": \"" << json_escape(f.src_ip)
            << "\", \"dst_ip\": \"" << json_escape(f.dst_ip)
            << "\", \"src_mac\": \"" << json_escape(f.src_mac)
            << "\", \"dst_mac\": \"" << json_escape(f.dst_mac)
            << "\", \"vendor\": \"" << json_escape(f.vendor)
            << "\", \"mitigation\": \"" << json_escape(f.mitigation) << "\"}";
    }
    out << "\n  ],\n  \"arp_hosts\": {";
    bool afirst = true;
    for (const auto& kv : st.arp_hosts) {
        out << (afirst ? "\n" : ",\n") << "    \"" << json_escape(kv.first) << "\": [";
        afirst = false;
        bool mfirst = true;
        for (const auto& m : kv.second) {
            out << (mfirst ? "\"" : ", \"") << json_escape(m) << "\"";
            mfirst = false;
        }
        out << "]";
    }
    out << "\n  },\n  \"vlans\": {";
    bool vfirst = true;
    for (const auto& kv : st.vlan_counts) {
        out << (vfirst ? "\n" : ",\n") << "    \"" << kv.first << "\": " << kv.second;
        vfirst = false;
    }
    out << "\n  }\n}\n";
    std::cout << "[+] JSON written to " << path << "\n";
}

void print_summary(const State& st) {
    std::cout << "\nSUMMARY\n-------\n";
    std::cout << "frames: " << st.frames << "\n";
    std::map<std::string, int> by_proto;
    for (const auto& kv : st.findings) by_proto[kv.second.proto]++;
    for (const auto& kv : by_proto) std::cout << "  " << kv.first << ": " << kv.second << " finding(s)\n";
    if (!st.vlan_counts.empty()) {
        std::cout << "  VLANs:";
        for (const auto& kv : st.vlan_counts) std::cout << " " << kv.first;
        std::cout << "\n";
    }
    std::cout << "  ARP hosts: " << st.arp_hosts.size() << "\n";
}

void write_arp_file(const State& st) {
    std::ofstream out("wirehound_passive_arp.txt");
    out << "WireHound: Passive ARP Host Discovery\nTime: " << timestamp() << "\n";
    out << "--------------------------------------------------\n";
    for (const auto& kv : st.arp_hosts)
        for (const auto& mac : kv.second)
            out << kv.first << " - " << mac << "\n";
}

void write_vlan_file(const State& st) {
    std::ofstream out("wirehound_discovered_vlan.txt");
    out << "WireHound: Discovered VLAN ID\nTime: " << timestamp() << "\n";
    out << "--------------------------------------------------------------------------------\n";
    out << "VLAN ID\t\tFrames Count\n";
    out << "--------------------------------------------------------------------------------\n";
    for (const auto& kv : st.vlan_counts)
        out << kv.first << "\t\t" << kv.second << "\n";
}

} // anonymous namespace

int main(int argc, char** argv) {
    // -h / --help anywhere -> usage, exit 0.
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-h" || a == "--help") { print_usage(); return 0; }
    }

    Options opt;
    std::string arg_err;
    if (!parse_args(argc, argv, opt, arg_err)) {
        if (!arg_err.empty()) std::cerr << "[-] " << arg_err << "\n";
        print_usage();
        return 1;
    }
    if (opt.input.empty() && opt.iface.empty()) { print_usage(); return 1; }
    if (!opt.input.empty() && !opt.iface.empty()) {
        std::cerr << "[-] --input and --interface are mutually exclusive\n";
        return 1;
    }
    if (!opt.output.empty() && !opt.input.empty()) {
        std::cerr << "[!] --output is only used in live mode (--interface); ignored for --input\n";
    }

    banner();
    State st;
    std::signal(SIGINT, on_sigint);
#ifndef _WIN32
    std::signal(SIGTERM, on_sigint);
#endif

    if (!opt.input.empty()) {
        // ---- Cold mode ----
        std::cout << "[+] Analyzing pcap file: " << opt.input << "\n\n";
        std::string err;
        bool ok = read_pcap(opt.input, [&](const uint8_t* d, size_t n) { on_frame(d, n, st); }, err);
        if (!ok) { std::cerr << "[-] " << err << "\n"; return 2; }
    } else {
        // ---- Hot mode ----
#ifndef _WIN32
        if (geteuid() != 0) {
            std::cerr << "[!] Warning: not root. Live capture may fail "
                         "(need root or CAP_NET_RAW).\n";
        }
#endif
        std::cout << "[*] Start Sniffing on " << opt.iface;
        if (opt.timer > 0) std::cout << " for " << opt.timer << " seconds";
        std::cout << " (Ctrl+C to stop)\n";

        if (!opt.output.empty()) {
            std::string err;
            st.writer = open_pcap_writer(opt.output, err);
            if (!st.writer) { std::cerr << "[-] " << err << "\n"; return 2; }
        }

        std::string err;
        bool ok = capture_live(opt.iface, opt.timer, [&](const uint8_t* d, size_t n) {
            on_frame(d, n, st);
            if (st.writer) {
                auto now = std::chrono::system_clock::now();
                auto sec = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();
                auto usec = std::chrono::duration_cast<std::chrono::microseconds>(now.time_since_epoch()).count() % 1000000;
                std::string werr;
                write_pcap_packet(st.writer, d, n, (uint32_t)sec, (uint32_t)usec, werr);
            }
        }, err);

        if (st.writer) close_pcap_writer(st.writer);
        if (capture_stop_flag) std::cout << "\n[*] Interrupted by user.\n";
        if (!ok) { std::cerr << "[-] " << err << "\n"; return 2; }
    }

    std::cout << "\n[+] Analyzed " << st.frames << " frames.\n";

    if (opt.passive_arp) {
        std::cout << "\n[+] Passive ARP Hosts (" << st.arp_hosts.size() << " IPs):\n";
        for (const auto& kv : st.arp_hosts)
            for (const auto& mac : kv.second)
                std::cout << "    " << kv.first << " -> " << mac << "\n";
        write_arp_file(st);
        std::cout << "[*] Saved to wirehound_passive_arp.txt\n";
    }

    if (opt.search_vlan) {
        std::cout << "\n[+] Discovered VLAN IDs (" << st.vlan_counts.size() << "):\n";
        for (const auto& kv : st.vlan_counts)
            std::cout << "    VLAN " << kv.first << " : " << kv.second << " frames\n";
        write_vlan_file(st);
        std::cout << "[*] Saved to wirehound_discovered_vlan.txt\n";
    }

    print_findings(st, opt.filter);
    if (opt.summary) print_summary(st);
    if (!opt.json_path.empty()) write_json(st, opt.json_path);
    std::cout << "\n[+] Done.\n";
    return 0;
}
