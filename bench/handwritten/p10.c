#include <stdio.h>
#include <stdlib.h>

static int stage(char *scratch, int abort_early)
{
    if (abort_early) {
        free(scratch);
        return -1;
    }
    scratch[0] = 'x';
    return 0;
}

static int run_job(int abort_early)
{
    char *scratch = malloc(64);
    if (scratch == NULL)
        return -1;
    int rc = stage(scratch, abort_early);
    if (rc == 0)
        free(scratch);
    return rc;
}

int main(int argc, char **argv)
{
    printf("%d\n", run_job(argc > 1));
    return 0;
}
