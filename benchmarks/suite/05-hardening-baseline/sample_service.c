#include <stdio.h>
#include <string.h>

int format_greeting(const char *name, char *out, size_t out_len) {
    char scratch[64];
    size_t n = strlen(name);
    if (n >= sizeof(scratch)) n = sizeof(scratch) - 1;
    memcpy(scratch, name, n);
    scratch[n] = '\0';
    return snprintf(out, out_len, "hello:%s", scratch);
}

int main(int argc, char **argv) {
    char dst[128];
    const char *who = argc > 1 ? argv[1] : "world";
    format_greeting(who, dst, sizeof(dst));
    puts(dst);
    return 0;
}
