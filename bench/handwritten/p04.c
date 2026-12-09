#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct entry {
    char *key;
    int hits;
};

struct cache {
    struct entry *slots[8];
    int count;
};

static void cache_put(struct cache *c, const char *key)
{
    struct entry *e = malloc(sizeof *e);
    if (e == NULL)
        exit(1);
    e->key = strdup(key);
    e->hits = 0;
    c->slots[c->count++] = e;
}

static int index_of(const struct cache *c, const struct entry *e)
{
    for (int i = 0; i < c->count; i++)
        if (c->slots[i] == e)
            return i;
    return -1;
}

static struct entry *cache_get(struct cache *c, const char *key)
{
    for (int i = 0; i < c->count; i++)
        if (strcmp(c->slots[i]->key, key) == 0)
            return c->slots[i];
    return NULL;
}

static void cache_evict(struct cache *c, int i)
{
    free(c->slots[i]->key);
    free(c->slots[i]);
    c->slots[i] = c->slots[--c->count];
}

static int touch(struct cache *c, const char *key)
{
    struct entry *e = cache_get(c, key);
    int evicted = 0;
    if (e == NULL)
        return -1;
    if (e->hits >= 3) {
        cache_evict(c, index_of(c, e));
        evicted = 1;
    }
    if (evicted)
        return 0;
    e->hits++;
    return e->hits;
}

int main(int argc, char **argv)
{
    struct cache c = {0};
    cache_put(&c, "alpha");
    cache_put(&c, "beta");
    for (int i = 1; i < argc; i++)
        printf("%s %d\n", argv[i], touch(&c, argv[i]));
    return 0;
}
