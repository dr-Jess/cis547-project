#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct strbuf {
    char *data;
    size_t len;
    size_t cap;
};

static void strbuf_init(struct strbuf *b)
{
    b->cap = 8;
    b->len = 0;
    b->data = malloc(b->cap);
    if (b->data == NULL)
        exit(1);
    b->data[0] = '\0';
}

static void strbuf_append(struct strbuf *b, const char *s)
{
    char *end = b->data + b->len;
    size_t n = strlen(s);
    if (b->len + n + 1 > b->cap) {
        b->cap = (b->len + n + 1) * 2;
        b->data = realloc(b->data, b->cap);
        if (b->data == NULL)
            exit(1);
    }
    memcpy(end, s, n + 1);
    b->len += n;
}

int main(int argc, char **argv)
{
    struct strbuf b;
    strbuf_init(&b);
    for (int i = 1; i < argc; i++)
        strbuf_append(&b, argv[i]);
    puts(b.data);
    free(b.data);
    return 0;
}
