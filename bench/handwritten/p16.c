#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static char *log_tag;

static void set_tag(const char *tag)
{
    free(log_tag);
    log_tag = strdup(tag);
}

static void shutdown_logging(void)
{
    free(log_tag);
    log_tag = NULL;
}

static void log_message(const char *msg)
{
    printf("[%s] %s\n", log_tag != NULL ? log_tag : "-", msg);
}

int main(void)
{
    set_tag("app");
    log_message("start");
    shutdown_logging();
    log_message("stop");
    return 0;
}
