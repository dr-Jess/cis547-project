#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct config {
    int version;
};

static int parse(char *buf, size_t len, struct config *cfg)
{
    if (len < 4 || buf[0] != '#') {
        free(buf);
        return -1;
    }
    cfg->version = buf[1] - '0';
    return 0;
}

static int load_config(const char *text, struct config *cfg)
{
    size_t len = strlen(text);
    char *buf = malloc(len + 1);
    if (buf == NULL)
        return -1;
    memcpy(buf, text, len + 1);
    int rc = parse(buf, len, cfg);
    if (rc != 0) {
        fprintf(stderr, "cannot parse config starting with '%c'\n", buf[0]);
        return rc;
    }
    free(buf);
    return 0;
}

int main(int argc, char **argv)
{
    struct config cfg;
    if (argc > 1 && load_config(argv[1], &cfg) == 0)
        printf("version %d\n", cfg.version);
    return 0;
}
