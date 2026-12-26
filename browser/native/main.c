// Embed the reviewed script. No lookup in the caller's working directory.
#include <unistd.h>
static char script[] = {
#include "host.inc"
0};
int main(int argc, char **argv) {
    if (argc != 2) return 1;
    char *args[] = {"/usr/bin/python3", "-I", "-S", "-B", "-c", script, argv[1], NULL};
    char *env[] = {NULL};
    execve(args[0], args, env);
    return 1;
}
