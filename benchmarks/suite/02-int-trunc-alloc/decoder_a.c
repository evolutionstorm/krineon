#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int decode_a(const uint8_t *in, uint32_t count) {
    uint16_t sz = (uint16_t)(count * 8);
    uint8_t *buf = (uint8_t *)malloc(sz);
    if (!buf) return -1;
    memcpy(buf, in, count);
    int res = buf[0];
    free(buf);
    return res;
}

int main(int argc, char **argv) {
    uint8_t data[16] = {1, 2, 3, 4};
    if (argc > 1 && strcmp(argv[1], "repro") == 0) {
        return decode_a(data, 8192);
    }
    return decode_a(data, 4) == 1 ? 0 : 1;
}
