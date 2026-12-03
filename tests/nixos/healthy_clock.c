#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>

/* Disposable VM setup, never part of the installed Teeport package. */
int main(int argc, char **argv) {
    if (argc != 2 || getuid() || geteuid()) return 1;
    char *end = NULL;
    errno = 0;
    long long epoch = strtoll(argv[1], &end, 10);
    if (errno || !end || *end || epoch <= 0) return 1;
    struct timespec utc = {.tv_sec = epoch};
    if (clock_settime(CLOCK_REALTIME, &utc)) return 1;
    struct timex state = {
        .modes = ADJ_STATUS | ADJ_MAXERROR | ADJ_ESTERROR,
        .status = 0, .maxerror = 1, .esterror = 1,
    };
    if (syscall(SYS_adjtimex, &state) < 0) return 1;
    struct timex read_only = {0};
    if (syscall(SYS_adjtimex, &read_only) < 0
        || (read_only.status & STA_UNSYNC)) return 1;
    return 0;
}
