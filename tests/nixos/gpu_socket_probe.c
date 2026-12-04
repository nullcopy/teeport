#define _GNU_SOURCE
#include <stdio.h>
#include <sys/stat.h>
#include <unistd.h>

/* Disposable worker tree for the private socket's cleanup/EOF contract. */
int main(void) {
    unsigned char request[6], surplus;
    size_t used = 0;
    while (used < sizeof(request)) {
        ssize_t count = read(0, request + used, sizeof(request) - used);
        if (count <= 0) return 2;
        used += (size_t)count;
    }
    if (request[0] || request[1] || request[2] || request[3] != 2 ||
        read(0, &surplus, 1) != 0) return 2;
    pid_t descendants[8];
    for (size_t i = 0; i < 8; ++i) {
        descendants[i] = fork();
        if (descendants[i] < 0) return 2;
        if (!descendants[i]) for (;;) pause();
    }
    FILE *file = fopen("/run/teeport-gpu-socket-probe/pids-new", "w");
    if (!file) return 2;
    fprintf(file, "%u %ld %ld", request[5], (long)getppid(), (long)getpid());
    for (size_t i = 0; i < 8; ++i) fprintf(file, " %ld", (long)descendants[i]);
    if (fchmod(fileno(file), 0644) || fclose(file) ||
        rename("/run/teeport-gpu-socket-probe/pids-new",
               "/run/teeport-gpu-socket-probe/pids")) return 2;
    if (request[4] == 'q' || request[4] == 'p' || request[4] == 'f') {
        if (write(1, "\0\0\0\2ok", 6) != 6) return 2;
        if (request[4] == 'q') return 0;
        if (request[4] == 'f') return 1;
    }
    for (;;) pause();
}
