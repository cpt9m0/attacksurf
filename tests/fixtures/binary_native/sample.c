#include <stdio.h>
#include <string.h>

int greet(const char *name) {
    char buf[64];
    snprintf(buf, sizeof(buf), "hello %s", name ? name : "world");
    return (int)strlen(buf);
}

int main(int argc, char **argv) {
    return greet(argc > 1 ? argv[1] : "world") > 0 ? 0 : 1;
}
