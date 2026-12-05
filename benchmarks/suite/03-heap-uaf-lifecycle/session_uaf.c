#include <stdlib.h>

struct Session {
    int state;
    int flags;
};

int read_after_free_session(void) {
    struct Session *s = (struct Session *)malloc(sizeof(struct Session));
    if (!s) return 0;
    s->state = 7;
    free(s);
    return s->state;
}
