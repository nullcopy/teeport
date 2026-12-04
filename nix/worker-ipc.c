#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REQUEST_MAX (8U * 1024U * 1024U)
#define REPLY_MAX (1024U * 1024U)
/* Internal client exit contract: the remote cleanup barrier was not observed. */
#define CLEANUP_UNCERTAIN 125
#define CONFIRMED_FAILURE 126
static const unsigned char cleanup_marker[8] = {'T', 'P', 'C', 'L', 0, 0, 0, 1};
static volatile sig_atomic_t stopping;
static volatile sig_atomic_t completing_reply;
static void stop(int signal_number) {
    (void)signal_number;
    if (!completing_reply) stopping = 1;
}

static int64_t milliseconds(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 ? -1 : fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* Monitor peer failure while writing a completed reply. */
static int ready(int fd, short events, int peer, int64_t deadline) {
    while (!stopping) {
        int64_t remaining = deadline - milliseconds();
        if (remaining <= 0) return -1;
        struct pollfd fds[2] = {{fd, events, 0}, {peer, 0, 0}};
        int result = poll(fds, peer < 0 ? 1 : 2, remaining > 50 ? 50 : (int)remaining);
        if (result < 0 && errno != EINTR) return -1;
        if (peer >= 0 && (fds[1].revents & (POLLHUP | POLLERR | POLLNVAL))) return -1;
        if (fds[0].revents & POLLNVAL) return -1;
        if (fds[0].revents & (events | POLLHUP | POLLERR)) return 0;
    }
    return -1;
}

static uint32_t frame_length(const unsigned char *data) {
    return ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16)
        | ((uint32_t)data[2] << 8) | data[3];
}

static int valid_frame(const unsigned char *data, size_t used, size_t maximum) {
    if (used < 5) return 0;
    uint32_t length = frame_length(data);
    return length > 0 && length <= maximum && used == (size_t)length + 4;
}

static unsigned char *read_frame(int fd, size_t maximum, size_t *length,
                                int require_eof, int *eof, int64_t deadline) {
    unsigned char *data = calloc(maximum + 5, 1);
    if (!data || nonblocking(fd)) { free(data); return NULL; }
    size_t used = 0;
    while (used < maximum + 5 && !ready(fd, POLLIN, -1, deadline)) {
        ssize_t count = read(fd, data + used, maximum + 5 - used);
        if (!count) {
            if (eof) *eof = 1;
            if (valid_frame(data, used, maximum)) { *length = used; return data; }
            break;
        }
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            break;
        }
        used += (size_t)count;
        if (used >= 4 && (!frame_length(data) || frame_length(data) > maximum
                          || used > (size_t)frame_length(data) + 4)) break;
        if (!require_eof && valid_frame(data, used, maximum)) {
            *length = used;
            return data;
        }
    }
    free(data);
    return NULL;
}

static int write_all(int fd, const unsigned char *data, size_t length,
                     int peer, size_t *progress, int64_t deadline) {
    if (nonblocking(fd)) return -1;
    size_t used = 0;
    while (used < length && !ready(fd, POLLOUT, peer, deadline)) {
        ssize_t count = write(fd, data + used, length - used);
        if (count > 0) used += (size_t)count;
        else if (!count || (errno != EINTR && errno != EAGAIN)) return -1;
        if (progress) *progress = used;
    }
    return used == length ? 0 : -1;
}

#ifdef IPC_CLIENT
struct completion {
    unsigned char *bytes;
    size_t used;
    int invalid, eof;
};

static int read_completion(int fd, struct completion *reply, int64_t deadline) {
    while (!reply->invalid && !ready(fd, POLLIN, -1, deadline)) {
        ssize_t count = read(fd, reply->bytes + reply->used, REPLY_MAX + 13 - reply->used);
        if (count < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            reply->invalid = 1;
            return -1;
        }
        if (!count) reply->eof = 1;
        else reply->used += (size_t)count;
        if (reply->used >= 4) {
            size_t length = frame_length(reply->bytes);
            size_t expected = length + 4 + sizeof(cleanup_marker);
            if (length > REPLY_MAX || reply->used > expected
                || (reply->used == expected &&
                    memcmp(reply->bytes + length + 4, cleanup_marker, sizeof(cleanup_marker)))) {
                reply->invalid = 1;
                return -1;
            }
            if (reply->eof) {
                if (reply->used == expected) return 0;
                reply->invalid = 1;
                return -1;
            }
        } else if (reply->eof) {
            reply->invalid = 1;
            return -1;
        }
    }
    return -1;
}

static int cancel_remote(int fd, int request_complete, struct completion *reply) {
    /* A cancellation byte keeps the read half open for a cleanup/EOF barrier. */
    stopping = 0;
    int64_t deadline = milliseconds() + 900;
    const unsigned char cancel = 0;
    if (request_complete) {
        /* A failed cancellation write does not establish peer cleanup. */
        (void)write_all(fd, &cancel, 1, -1, NULL, deadline);
    } else {
        /* A cancellation byte could accidentally complete a truncated frame. */
        (void)shutdown(fd, SHUT_WR);
    }
    if (!reply->invalid && !reply->eof) {
        return read_completion(fd, reply, deadline) == 0;
    }
    /* An invalid boundary can never be repaired by finding marker-like bytes. */
    unsigned char discard[4096];
    while (!ready(fd, POLLIN, -1, deadline)) {
        ssize_t count = read(fd, discard, sizeof(discard));
        if (!count) return 0;
        if (count < 0 && errno != EINTR && errno != EAGAIN) return 0;
    }
    return 0;
}

static int run(int argc, char **argv, int64_t deadline) {
    if (argc != (EXPECTED_CONFIG[0] ? 3 : 2) || strcmp(argv[1], EXPECTED_WORKER)
        || (EXPECTED_CONFIG[0] && strcmp(argv[2], EXPECTED_CONFIG))) return -1;
    size_t request_length = 0;
    unsigned char *request = read_frame(STDIN_FILENO, REQUEST_MAX, &request_length, 1, NULL, deadline);
    if (!request) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (sizeof(WORKER_SOCKET) > sizeof(address.sun_path)) { free(request); return -1; }
    memcpy(address.sun_path, WORKER_SOCKET, sizeof(WORKER_SOCKET));
    int result = -1;
    int connected = 0, remote_eof = 0;
    size_t sent = 0;
    struct completion reply = {.bytes = calloc(REPLY_MAX + 13, 1)};
    if (!reply.bytes) goto done;
    if (fd < 0) goto done;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        if (errno != EINPROGRESS || ready(fd, POLLOUT, -1, deadline)) goto done;
        int error = 0;
        socklen_t size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) goto done;
    }
    connected = 1;
    if (write_all(fd, request, request_length, -1, &sent, deadline)) goto done;
    if (!read_completion(fd, &reply, deadline)) {
        remote_eof = 1;
        size_t length = frame_length(reply.bytes);
        if (length) result = write_all(STDOUT_FILENO, reply.bytes, length + 4, -1, NULL, deadline);
    }
done:
    if (connected && !remote_eof) {
        int confirmed = cancel_remote(fd, sent == request_length, &reply);
        if (sent == request_length && !confirmed) result = CLEANUP_UNCERTAIN;
    }
    if (fd >= 0) close(fd);
    free(request);
    free(reply.bytes);
    return result;
}
#else
static void discard_peer_input(int64_t deadline) {
    unsigned char discard[4096];
    do {
        ssize_t count = read(STDIN_FILENO, discard, sizeof(discard));
        if (count <= 0) break;
    } while (milliseconds() < deadline);
}

static int reap(pid_t child) {
    /* The fixed helper supervisor terminates and reaps its worker group. */
    kill(-child, SIGTERM);
    int64_t deadline = milliseconds() + 1000;
    int status = 0;
    while (milliseconds() < deadline) {
        pid_t found = waitpid(child, &status, WNOHANG);
        if (found == child) return WIFEXITED(status) && WEXITSTATUS(status) != CLEANUP_UNCERTAIN;
        if (found < 0 && errno == ECHILD) return 0;
        struct timespec pause = {0, 1000000};
        nanosleep(&pause, NULL);
    }
    kill(-child, SIGKILL);
    while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
    return 0;
}

static int run(int argc, char **argv, int64_t deadline) {
    if ((argc != 3 && argc != 4) || argv[1][0] != '/' || argv[2][0] != '/'
        || (argc == 4 && argv[3][0] != '/')) return -1;
    size_t request_length = 0;
    unsigned char *request = read_frame(STDIN_FILENO, REQUEST_MAX, &request_length, 0, NULL, deadline);
    if (!request) return -1;
    unsigned char *reply = calloc(REPLY_MAX + 12, 1);
    int input[2] = {-1, -1}, output[2] = {-1, -1};
    pid_t child = -1;
    int result = -1, reaped = 0, status = 0, success = 0;
    size_t received = 0;
    if (!reply || pipe2(input, O_CLOEXEC) || pipe2(output, O_CLOEXEC)) goto done;
    child = fork();
    if (child < 0) goto done;
    if (!child) {
        int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (setpgid(0, 0) || dup2(input[0], STDIN_FILENO) < 0
            || dup2(output[1], STDOUT_FILENO) < 0
            || null < 0 || dup2(null, STDERR_FILENO) < 0) _exit(126);
        close(null);
        close(input[0]); close(input[1]); close(output[0]); close(output[1]);
        execv(argv[1], argv + 1);
        _exit(126);
    }
    (void)setpgid(child, child);
    close(input[0]); input[0] = -1;
    close(output[1]); output[1] = -1;
    if (nonblocking(input[1]) || nonblocking(output[0])) goto done;
    size_t written = 0;
    int eof = 0;
    while (!stopping && milliseconds() < deadline) {
        struct pollfd fds[3] = {
            {STDIN_FILENO, POLLIN, 0}, {input[1], POLLOUT, 0}, {output[0], POLLIN, 0}
        };
        if (poll(fds, 3, 20) < 0 && errno != EINTR) goto done;
        if (fds[0].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) goto done;
        if (input[1] >= 0 && (fds[1].revents & POLLOUT)) {
            ssize_t count = write(input[1], request + written, request_length - written);
            if (count > 0) written += (size_t)count;
            else if (!count || (errno != EAGAIN && errno != EINTR)) goto done;
            if (written == request_length) { close(input[1]); input[1] = -1; }
        }
        if (!eof && (fds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t count = read(output[0], reply + received, REPLY_MAX + 5 - received);
            if (count > 0) {
                received += (size_t)count;
                if (received == REPLY_MAX + 5 || (received >= 4 &&
                    (!frame_length(reply) || frame_length(reply) > REPLY_MAX
                     || received > (size_t)frame_length(reply) + 4))) goto done;
            } else if (!count) eof = 1;
            else if (errno != EAGAIN && errno != EINTR) goto done;
        }
        if (!reaped) {
            pid_t found = waitpid(child, &status, WNOHANG);
            if (found == child) reaped = 1;
            else if (found < 0 && errno != EINTR) goto done;
        }
        if (reaped && (!WIFEXITED(status) || WEXITSTATUS(status))) goto done;
        if (reaped && eof) {
            if (written != request_length || !valid_frame(reply, received, REPLY_MAX)) goto done;
            /* No bytes reach the peer until the fixed worker exits successfully. */
            success = 1;
            break;
        }
    }
done:
    if (child > 0) {
        int clean = reaped ? WIFEXITED(status) && WEXITSTATUS(status) != CLEANUP_UNCERTAIN : reap(child);
        if (!clean) {
            /* Abnormal launcher death cannot establish descendant reaping. */
            kill(-child, SIGTERM);
            kill(-child, SIGKILL);
            result = CLEANUP_UNCERTAIN;
        } else if (success) {
            /* Cleanup is already proven. Cancellation must finish this one
             * wrapper, never truncate it or append a second failure frame. */
            completing_reply = 1;
            stopping = 0;
            memcpy(reply + received, cleanup_marker, sizeof(cleanup_marker));
            result = write_all(STDOUT_FILENO, reply, received + sizeof(cleanup_marker), -1, NULL, deadline);
            /* Consume pending cancellation input so closing the cleaned
             * connection need not reset a fully emitted confirmation. */
            discard_peer_input(deadline);
        } else {
            unsigned char failure[12] = {0};
            memcpy(failure + 4, cleanup_marker, sizeof(cleanup_marker));
            /* Fixed nonblocking write, inside the existing cleanup budget. */
            stopping = 0;
            (void)nonblocking(STDOUT_FILENO);
            ssize_t count = write(STDOUT_FILENO, failure, sizeof(failure));
            if (count != (ssize_t)sizeof(failure)) result = CLEANUP_UNCERTAIN;
            discard_peer_input(deadline);
        }
    }
    for (size_t i = 0; i < 2; ++i) {
        if (input[i] >= 0) close(input[i]);
        if (output[i] >= 0) close(output[i]);
    }
    free(reply);
    free(request);
    return result;
}
#endif

int main(int argc, char **argv) {
    struct rlimit core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &core) || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)) return CONFIRMED_FAILURE;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, stop);
    signal(SIGINT, stop);
    signal(SIGHUP, stop);
    int64_t now = milliseconds();
    if (now < 0) return CONFIRMED_FAILURE;
    int result = run(argc, argv, now + 30000);
    return result == CLEANUP_UNCERTAIN ? CLEANUP_UNCERTAIN : result ? CONFIRMED_FAILURE : 0;
}
