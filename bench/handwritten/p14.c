#include <stdio.h>
#include <stdlib.h>

struct shared {
    int refs;
    char *bytes;
};

static struct shared *shared_new(size_t n)
{
    struct shared *s = malloc(sizeof *s);
    if (s == NULL)
        exit(1);
    s->refs = 1;
    s->bytes = calloc(n, 1);
    return s;
}

static void shared_release(struct shared *s)
{
    if (--s->refs <= 0) {
        free(s->bytes);
        free(s);
    }
}

int main(void)
{
    struct shared *a = shared_new(16);
    struct shared *b = a;
    b->bytes[0] = 'q';
    shared_release(a);
    shared_release(b);
    return 0;
}
