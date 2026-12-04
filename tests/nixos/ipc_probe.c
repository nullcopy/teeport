#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(void) {
    unsigned char input[4096];
    while (read(0, input, sizeof(input)) > 0) {}
    const char *mode = getenv("PROBE_MODE");
    if (!mode) return 2;
    if (!strcmp(mode, "reserved")) return 125;
    static const unsigned char reply[] = {0, 0, 0, 2, 1, 1};
    if (!strcmp(mode, "hang") || !strcmp(mode, "escape")) {
        pid_t child = fork();
        if (child < 0) return 2;
        if (!child) {
            if (!strcmp(mode, "escape") && setsid() < 0) return 2;
            for (;;) pause();
        }
        const char *pid_file = getenv("PROBE_PID_FILE");
        if (pid_file) {
            FILE *file = fopen(pid_file, "w");
            if (!file) return 2;
            fprintf(file, "%ld", (long)child);
            fclose(file);
        }
        for (;;) pause();
    }
    if (!strcmp(mode, "empty")) return 0;
    if (!strcmp(mode, "zero")) {
        if (write(1, "\0\0\0\0", 4) != 4) return 2;
        return 0;
    }
    if (!strcmp(mode, "large")) {
        if (write(1, "\x00\x20\x00\x00", 4) != 4) return 2;
        return 0;
    }
    if (!strcmp(mode, "short")) {
        if (write(1, reply, sizeof(reply) - 1) != sizeof(reply) - 1) return 2;
        return 0;
    }
    if (write(2, "ipc_stderr_canary", 17) != 17) return 2;
    if (write(1, reply, sizeof(reply)) != sizeof(reply)) return 2;
    if (!strcmp(mode, "trailing") && write(1, "x", 1) != 1) return 2;
    return !strcmp(mode, "failure") ? 1 : 0;
}
