// Exercise SysV varargs in both registers and stack slots, and compare the
// resulting file independently of the process streams.
#include <stdio.h>

int main(int argc, char **argv) {
    FILE *in = argc > 1 ? fopen(argv[1], "rb") : stdin;
    if (!in) {
        fprintf(stderr, "cannot open %s\n", argv[1]);
        return 2;
    }
    FILE *out = fopen("summary", "wb");
    if (!out) return 3;
    char buf[512];
    unsigned long offset = 0;
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, in))) {
        if (fprintf(out, "%08lx %zu %c %d %u %.*s %%\n",
                offset, n, 'A', -17, (unsigned char)buf[0], (int)n, buf) < 0) return 4;
        offset += n;
    }
    if (ferror(in) || fclose(out)) return 5;
    if (in != stdin) fclose(in);
    printf("read %lu bytes\n", offset);
    return 0;
}
