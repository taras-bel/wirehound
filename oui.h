#ifndef WIREHOUND_OUI_H
#define WIREHOUND_OUI_H

#include <string>

namespace wirehound {
std::string lookup_vendor(const unsigned char* mac);
}
#endif
