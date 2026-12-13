// capture.cpp — live packet capture.
// Linux: AF_PACKET raw socket (no external library).
// Windows: dynamically loads Npcap's wpcap.dll; if not installed,
//          returns a clear error message. Npcap is required on Windows
//          for passive sniffing — this is unavoidable on any language.

#include "capture.h"
#include <cstring>
#include <chrono>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <sys/socket.h>
#include <netpacket/packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <unistd.h>
#include <poll.h>
#include <errno.h>
#endif

namespace wirehound {

volatile sig_atomic_t capture_stop_flag = 0;

#ifndef _WIN32
bool capture_live(const std::string& iface, int seconds,
                  const FrameCallback& cb, std::string& err) {
    int ifindex = if_nametoindex(iface.c_str());
    if (ifindex == 0) { err = "unknown interface: " + iface; return false; }

    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock < 0) { err = "socket(AF_PACKET) failed (need root): " + std::string(strerror(errno)); return false; }

    sockaddr_ll addr{};
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = ifindex;
    if (bind(sock, (sockaddr*)&addr, sizeof(addr)) < 0) {
        err = "bind() failed: " + std::string(strerror(errno));
        close(sock);
        return false;
    }

    auto start = std::chrono::steady_clock::now();
    uint8_t buf[65535];
    while (true) {
        if (seconds > 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= seconds) break;
        }
        pollfd pfd{sock, POLLIN, 0};
        int r = poll(&pfd, 1, 1000); // 1s tick so timer works
        if (r == 0) continue;
        if (r < 0) { if (errno == EINTR) continue; err = "poll() failed"; break; }

        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0, nullptr, nullptr);
        if (n > 0) cb(buf, (size_t)n);
    }
    close(sock);
    return true;
}
#else
// Windows: use Npcap via dynamic loading to avoid link-time dependency.
typedef struct pcap pcap_t;
struct PcapPkthdr { unsigned int ts_sec, ts_usec, incl_len, orig_len; };
typedef pcap_t* (*fn_open_live)(const char*, int, int, int, char*);
typedef int (*fn_next_ex)(pcap_t*, PcapPkthdr**, const u_char**);
typedef void (*fn_close)(pcap_t*);
typedef const char* (*fn_geterr)(pcap_t*);

bool capture_live(const std::string& iface, int seconds,
                  const FrameCallback& cb, std::string& err) {
    HMODULE dll = LoadLibraryA("wpcap.dll");
    if (!dll) {
        err = "Npcap not found (wpcap.dll). Install Npcap from https://npcap.com/ "
              "to enable live sniffing on Windows. Cold mode (--input) works without it.";
        return false;
    }
    auto p_open = (fn_open_live)GetProcAddress(dll, "pcap_open_live");
    auto p_next = (fn_next_ex)GetProcAddress(dll, "pcap_next_ex");
    auto p_close = (fn_close)GetProcAddress(dll, "pcap_close");
    auto p_err = (fn_geterr)GetProcAddress(dll, "pcap_geterr");
    if (!p_open || !p_next || !p_close) {
        err = "wpcap.dll missing required functions";
        FreeLibrary(dll);
        return false;
    }

    char ebuf[256] = {0};
    // Npcap interface name looks like \Device\NPF_{GUID}; user may pass either.
    std::string name = iface;
    if (name.find("NPF_") == std::string::npos) name = "\\Device\\NPF_" + name;
    pcap_t* h = p_open(name.c_str(), 65535, 1, 1000, ebuf);
    if (!h) {
        err = std::string("pcap_open_live failed: ") + (p_err && h ? p_err(h) : ebuf);
        FreeLibrary(dll);
        return false;
    }

    auto start = std::chrono::steady_clock::now();
    while (true) {
        if (capture_stop_flag) break;
        if (seconds > 0) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= seconds) break;
        }
        PcapPkthdr* hdr = nullptr;
        const u_char* data = nullptr;
        int r = p_next(h, &hdr, &data);
        if (r == 1 && hdr && data) cb(data, hdr->incl_len);
        else if (r == -2) break; // EOF (only for savefiles)
        else if (r == -1) { err = "pcap_next_ex error"; break; }
    }
    p_close(h);
    FreeLibrary(dll);
    return true;
}
#endif

} // namespace wirehound
