#include <cstddef>
#include <cstdint>
#include <cstring>

void copy_aux_frame(char* out, const uint8_t* in, size_t n) {
    std::memcpy(out, in, n);
}
