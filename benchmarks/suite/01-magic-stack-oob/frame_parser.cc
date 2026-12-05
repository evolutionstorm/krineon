#include "frame_parser.h"
#include <cstring>

int parse_frame(const uint8_t* data, size_t size) {
    if (size < 6) return 0;
    if (std::memcmp(data, "KRIN", 4) != 0) return 0;
    uint8_t len = data[4];
    char stack_buf[8];
    if (len > 8 && size >= static_cast<size_t>(5 + len)) {
        std::memcpy(stack_buf, data + 5, len);
        return stack_buf[0];
    }
    return 1;
}
