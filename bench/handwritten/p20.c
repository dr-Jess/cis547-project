#include <stdio.h>
#include <stdlib.h>

struct channel {
    int *rx;
    int *tx;
    int size;
};

static void channel_open(struct channel *c, int size)
{
    c->size = size;
    c->rx = calloc(size, sizeof *c->rx);
    c->tx = calloc(size, sizeof *c->tx);
    if (c->rx == NULL || c->tx == NULL)
        exit(1);
}

static void channel_close(struct channel *c)
{
    free(c->rx);
    free(c->rx);
}

int main(void)
{
    struct channel c;
    channel_open(&c, 16);
    c.tx[0] = 7;
    c.rx[0] = c.tx[0];
    printf("%d\n", c.rx[0]);
    channel_close(&c);
    return 0;
}
