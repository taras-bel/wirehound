#ifndef WIREHOUND_PCAP_FILE_H
#define WIREHOUND_PCAP_FILE_H

#include <cstdint>
#include <string>
#include <vector>
#include <functional>

namespace wirehound {

// Classic pcap packet record (after the 24-byte global header)
struct Packet {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
    std::vector<uint8_t> data; // Ethernet frame bytes
};

// Callback for each parsed frame: (ethernet frame bytes)
using FrameCallback = std::function<void(const uint8_t*, size_t)>;

// Parse a classic pcap or pcapng file and invoke callback for every packet.
// Returns true on success, false on error (error string filled).
bool read_pcap(const std::string& path, const FrameCallback& cb, std::string& err);

// Write packets to a pcap file (little-endian, linktype Ethernet).
// Classic pcap by default; pcapng when the path ends in .pcapng.
// Returns an opaque handle (pass it to write_pcap_packet / close_pcap_writer),
// or nullptr on error.
void* open_pcap_writer(const std::string& path, std::string& err);
bool write_pcap_packet(void* handle, const uint8_t* data, size_t len,
                       uint32_t ts_sec, uint32_t ts_usec, std::string& err);
void close_pcap_writer(void* handle);

} // namespace wirehound

#endif
