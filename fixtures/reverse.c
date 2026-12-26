// Reverse stdin in a growing buffer, with an optional argument prefix.
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    char *prefix = strdup(argc > 1 ? argv[1] : "");
    size_t capacity = 8, used = 0;
    char *data = malloc(capacity);
    unsigned *counts = calloc(256, sizeof *counts);
    if (!data || !counts || !prefix) return 2;
    for (;;) {
        ssize_t n = read(0, data + used, capacity - used);
        if (n < 0) return 3;
        if (!n) break;
        used += n;
        if (used == capacity) {
            capacity *= 2;
            char *next = realloc(data, capacity);
            if (!next) return 2;
            data = next;
        }
    }
    for (size_t i = 0; i < used; ++i) counts[(unsigned char)data[i]]++;
    for (size_t i = 0; i < used / 2; ++i) {
        char tmp = data[i];
        data[i] = data[used-i-1];
        data[used-i-1] = tmp;
    }
    if (write(1, prefix, strlen(prefix)) < 0 || write(1, data, used) < 0) return 4;
    int status = counts['!'] & 7;
    free(counts);
    free(data);
    free(prefix);
    return status;
}
