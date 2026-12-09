#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct job {
    char *input;
    char *output;
};

static struct job *job_new(const char *text)
{
    struct job *j = malloc(sizeof *j);
    if (j == NULL)
        exit(1);
    j->input = strdup(text);
    j->output = malloc(strlen(text) + 1);
    if (j->input == NULL || j->output == NULL)
        exit(1);
    return j;
}

static void job_run(struct job *j)
{
    size_t n = strlen(j->input);
    for (size_t i = 0; i < n; i++)
        j->output[i] = (char)(j->input[n - 1 - i]);
    j->output[n] = '\0';
    free(j->input);
    j->input = NULL;
    printf("%s\n", j->output);
}

int main(int argc, char **argv)
{
    struct job *j = job_new(argc > 1 ? argv[1] : "hello");
    job_run(j);
    free(j->output);
    free(j);
    return 0;
}
