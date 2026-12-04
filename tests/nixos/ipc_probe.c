#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static void stop(int number) { (void)number; stopping = 1; }

int main(void) {
    unsigned char input[4096];
    while (read(0, input, sizeof(input)) > 0) {}
    const char *mode = getenv("PROBE_MODE");
    if (!mode) return 2;
    if (!strcmp(mode, "reserved")) return 125;
    if (!strcmp(mode, "bulk")) {
        static const unsigned char header[] = {0, 2, 0, 0};
        unsigned char body[4096];
        memset(body, 'z', sizeof(body));
        if (write(1, header, sizeof(header)) != sizeof(header)) return 2;
        for (size_t i = 0; i < 32; ++i) {
            if (write(1, body, sizeof(body)) != sizeof(body)) return 2;
        }
        return 0;
    }
    static const unsigned char reply[] = {0, 0, 0, 2, 1, 1};
    if (!strcmp(mode, "hang") || !strcmp(mode, "escape") || !strcmp(mode, "clean-hang")) {
        if (!strcmp(mode, "clean-hang")) signal(SIGTERM, stop);
        pid_t child = fork();
        if (child < 0) return 2;
        if (!child) {
            signal(SIGTERM, SIG_DFL);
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
        if (!strcmp(mode, "clean-hang")) {
            while (!stopping) usleep(1000);
            kill(child, SIGKILL);
            while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
            return 126;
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
