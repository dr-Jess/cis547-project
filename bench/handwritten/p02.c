#include <stdio.h>
#include <stdlib.h>

struct node {
    int value;
    struct node *next;
};

static struct node *push(struct node *head, int value)
{
    struct node *n = malloc(sizeof *n);
    if (n == NULL)
        exit(1);
    n->value = value;
    n->next = head;
    return n;
}

static int sum(const struct node *head)
{
    int total = 0;
    for (const struct node *n = head; n != NULL; n = n->next)
        total += n->value;
    return total;
}

static void list_clear(struct node *head)
{
    struct node *next;
    for (struct node *n = head; n != NULL; n = next) {
        next = n->next;
        free(n);
    }
}

int main(void)
{
    struct node *head = NULL;
    for (int i = 0; i < 4; i++)
        head = push(head, i);
    printf("%d\n", sum(head));
    list_clear(head);
    return 0;
}
