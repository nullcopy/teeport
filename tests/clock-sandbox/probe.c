#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/timex.h>
#include <time.h>
#include <unistd.h>

static int denied(long result) {
    return result == -1 && errno == EPERM;
}

int main(void) {
    struct timex query = {0};
    long result = syscall(SYS_adjtimex, &query);
    if (result < 0) {
        fputs("raw query blocked\n", stderr);
        return 1;
    }

    /* This tests syscall access, not synchronization or policy admission. */
    puts("raw query available");

    struct timex setter = {0};
    setter.modes = ADJ_STATUS;
    errno = 0;
    if (!denied(syscall(SYS_adjtimex, &setter))) {
        fputs("raw adjustment not denied\n", stderr);
        return 2;
    }
    puts("raw adjustment denied");

    errno = 0;
    if (!denied(syscall(SYS_clock_adjtime, CLOCK_REALTIME, &query))) {
        fputs("clock_adjtime not denied\n", stderr);
        return 3;
    }
    puts("clock_adjtime denied");

    struct timespec now = {0};
    if (clock_gettime(CLOCK_REALTIME, &now) < 0) {
        return 4;
    }
    errno = 0;
    if (!denied(syscall(SYS_clock_settime, CLOCK_REALTIME, &now))) {
        fputs("clock_settime not denied\n", stderr);
        return 5;
    }
    puts("clock_settime denied");
    if (access("/dev/rtc", F_OK) == 0 || access("/dev/rtc0", F_OK) == 0) {
        fputs("RTC device visible\n", stderr);
        return 6;
    }
    puts("RTC devices hidden");
    return 0;
}
