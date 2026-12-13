#ifndef WIREHOUND_PROTOCOLS_H
#define WIREHOUND_PROTOCOLS_H

#include <cstdint>
#include <string>
#include <vector>

namespace wirehound {

// One finding produced by the analyzer.
struct Finding {
    std::string proto;      // e.g. "STP", "CDP", "ARP"
    std::string impact;     // attack impact
    std::string tools;      // tools to attack with
    std::string mitigation; // how to fix
    std::string src_mac;
    std::string dst_mac;
    std::string src_ip;
    std::string dst_ip;
    std::string details;    // protocol-specific technical info (first line)
    std::vector<std::string> info; // additional "[*] ..." detail lines
    std::string vendor;     // OUI vendor (source MAC)
};

std::string mac_to_string(const uint8_t* mac);
std::string ip_to_string(uint32_t ip_be); // network byte order

// Analyze one Ethernet frame. Returns findings (may be empty).
// Also collects passive-ARP hosts and VLAN IDs into the provided containers.
std::vector<Finding> analyze_frame(
    const uint8_t* data, size_t len,
    std::vector<std::pair<std::string, std::string>>* arp_hosts, // (ip, mac)
    std::vector<uint16_t>* vlan_ids);

} // namespace wirehound

#endif
