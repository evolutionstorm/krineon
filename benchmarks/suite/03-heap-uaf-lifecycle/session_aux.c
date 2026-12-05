#include <stdlib.h>

struct Worker {
    int id;
    int active;
};

int sibling_uaf_worker(void) {
    struct Worker *w = (struct Worker *)malloc(sizeof(struct Worker));
    if (!w) return 0;
    w->id = 11;
    free(w);
    return w->id;
}
