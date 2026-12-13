#ifndef WIREHOUND_CAPTURE_H
#define WIREHOUND_CAPTURE_H

#include <string>
#include <functional>
#include <cstdint>
#include <signal.h>

namespace wirehound {

using FrameCallback = std::function<void(const uint8_t*, size_t)>;

// Set to non-zero (e.g. from a SIGINT handler) to stop capture_live gracefully.
extern volatile sig_atomic_t capture_stop_flag;

// Live-capture on an interface for `seconds` (0 = until interrupted).
// On Linux uses AF_PACKET raw socket. On Windows tries to use Npcap (wpcap.dll).
// Returns false and fills err on failure.
bool capture_live(const std::string& iface, int seconds,
                  const FrameCallback& cb, std::string& err);

} // namespace wirehound
#endif
