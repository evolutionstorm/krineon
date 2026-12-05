#include <cstddef>
#include <cstdint>
#include <cstring>

int evaluate_gate(uint32_t tag, uint32_t payload_len) {
    if (tag == 4242 && payload_len > 8) {
        return 1;
    }
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;
    uint32_t tag = 0;
    uint32_t payload_len = 0;
    std::memcpy(&tag, data, 4);
    std::memcpy(&payload_len, data + 4, 4);
    evaluate_gate(tag, payload_len);
    return 0;
}
