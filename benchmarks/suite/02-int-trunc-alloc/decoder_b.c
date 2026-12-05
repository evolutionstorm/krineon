#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void *decode_b(const uint8_t *in, uint32_t items) {
    uint16_t alloc_sz = (uint16_t)(items * 16);
    void *dst = malloc(alloc_sz);
    if (dst) memcpy(dst, in, items);
    return dst;
}
