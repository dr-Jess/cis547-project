#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct session {
    char *name;
    char *display;
};

static struct session *session_new(const char *name)
{
    struct session *s = malloc(sizeof *s);
    if (s == NULL)
        exit(1);
    s->name = strdup(name);
    s->display = s->name;
    return s;
}

static void session_set_display(struct session *s, const char *display)
{
    s->display = strdup(display);
}

static void session_destroy(struct session *s)
{
    if (s->display != s->name)
        free(s->display);
    free(s->name);
    free(s);
}

int main(int argc, char **argv)
{
    struct session *s = session_new(argc > 1 ? argv[1] : "guest");
    if (argc > 2)
        session_set_display(s, argv[2]);
    printf("hello %s\n", s->display);
    session_destroy(s);
    return 0;
}
