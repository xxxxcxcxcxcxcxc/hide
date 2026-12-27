#include "HideDarwin.h"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

static int is_socket(int fd, int family, int type) {
    struct sockaddr_storage address = {0};
    socklen_t len = sizeof(address);
    int actual = 0;
    socklen_t size = sizeof(actual);
    return getpeername(fd, (struct sockaddr *)&address, &len) == 0 &&
           address.ss_family == family &&
           getsockopt(fd, SOL_SOCKET, SO_TYPE, &actual, &size) == 0 && actual == type;
}

int hide_utun_index(int fd) {
    if (!is_socket(fd, AF_SYSTEM, SOCK_DGRAM)) return -1;
    char name[IFNAMSIZ] = {0};
    socklen_t len = sizeof(name);
    if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &len) != 0 ||
        !memchr(name, 0, sizeof(name)) || strncmp(name, "utun", 4) != 0 ||
        !name[4] || strspn(name + 4, "0123456789") != strlen(name + 4)) return -1;
    unsigned index = if_nametoindex(name);
    return index ? (int)index : -1;
}

int hide_open_utun(int channel) {
    if (geteuid() != 0 || !is_socket(channel, AF_UNIX, SOCK_STREAM)) return -1;
    int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
    if (fd < 0) return -1;
    struct ctl_info info = {0};
    strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
    struct sockaddr_ctl address = {
        .sc_len = sizeof(address), .sc_family = AF_SYSTEM,
        .ss_sysaddr = AF_SYS_CONTROL, .sc_unit = 0
    };
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && ioctl(fd, CTLIOCGINFO, &info) == 0) {
        address.sc_id = info.ctl_id;
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0 &&
            hide_utun_index(fd) > 0) return fd;
    }
    close(fd);
    return -1;
}

union control_buffer {
    struct cmsghdr alignment;
    unsigned char bytes[CMSG_SPACE(sizeof(int))];
};

static int send_descriptor(int channel, int fd, char version) {
    if (!is_socket(channel, AF_UNIX, SOCK_STREAM)) return -1;
    struct iovec payload = {&version, 1};
    union control_buffer control = {0};
    struct msghdr msg = { .msg_iov = &payload, .msg_iovlen = 1,
                          .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    header->cmsg_level = SOL_SOCKET;
    header->cmsg_type = SCM_RIGHTS;
    header->cmsg_len = CMSG_LEN(sizeof(fd));
    memcpy(CMSG_DATA(header), &fd, sizeof(fd));
    return sendmsg(channel, &msg, MSG_DONTWAIT) == 1 ? 0 : -1;
}

static int receive_descriptor(int channel, char expected) {
    if (!is_socket(channel, AF_UNIX, SOCK_STREAM)) return -1;
    char version = 0;
    struct iovec payload = {&version, 1};
    union control_buffer control = {0};
    struct msghdr msg = { .msg_iov = &payload, .msg_iovlen = 1,
                          .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes) };
    if (recvmsg(channel, &msg, MSG_DONTWAIT) != 1) return -1;
    struct cmsghdr *header = CMSG_FIRSTHDR(&msg);
    if (!header || header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS ||
        header->cmsg_len < CMSG_LEN(sizeof(int))) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(header), sizeof(fd));
    if (header->cmsg_len != CMSG_LEN(sizeof(int))) {
        // The receive buffer can hold one descriptor only. Close any
        // delivered descriptor even if the ancillary message was malformed.
        if (fd >= 0) close(fd);
        return -1;
    }
    if (version == expected && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) && fd >= 3 &&
        fcntl(fd, F_SETFD, FD_CLOEXEC) == 0) return fd;
    close(fd);
    return -1;
}

int hide_send_packet_fd(int channel, int fd) { return send_descriptor(channel, fd, 1); }

int hide_receive_packet_fd(int channel) {
    int fd = receive_descriptor(channel, 1);
    if (fd < 0) return -1;
    if (is_socket(fd, AF_UNIX, SOCK_DGRAM) || hide_utun_index(fd) > 0) return fd;
    close(fd);
    return -1;
}

int hide_send_guard_fd(int channel, int fd) {
    return is_socket(fd, AF_UNIX, SOCK_STREAM) ? send_descriptor(channel, fd, 3) : -1;
}

int hide_receive_guard_fd(int channel) {
    int fd = receive_descriptor(channel, 3);
    if (fd < 0) return -1;
    int enabled = 1;
    if (is_socket(fd, AF_UNIX, SOCK_STREAM) &&
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0) return fd;
    close(fd);
    return -1;
}

static int is_read_pipe(int fd) {
    struct stat info;
    int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && (flags & O_ACCMODE) == O_RDONLY && fstat(fd, &info) == 0 && S_ISFIFO(info.st_mode);
}

int hide_send_pipe_fd(int channel, int fd) {
    return is_read_pipe(fd) ? send_descriptor(channel, fd, 2) : -1;
}

int hide_receive_pipe_fd(int channel) {
    int fd = receive_descriptor(channel, 2);
    if (fd < 0) return -1;
    if (is_read_pipe(fd)) return fd;
    close(fd);
    return -1;
}

static int unix_socket(const char *path, struct sockaddr_un *address) {
    if (!path || strlen(path) >= sizeof(address->sun_path)) return -1;
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    address->sun_len = sizeof(*address);
    strlcpy(address->sun_path, path, sizeof(address->sun_path));
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    int enabled = 1;
    if (fd >= 0 && fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0) return fd;
    if (fd >= 0) close(fd);
    return -1;
}

int hide_listen_guard(const char *path) {
    struct sockaddr_un address;
    int fd = unix_socket(path, &address);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0 &&
        chmod(path, 0600) == 0 && listen(fd, 1) == 0 && fcntl(fd, F_SETFL, O_NONBLOCK) == 0) return fd;
    close(fd);
    return -1;
}

int hide_connect_guard(const char *path) {
    struct sockaddr_un address;
    int fd = unix_socket(path, &address);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) == 0) return fd;
    close(fd);
    return -1;
}

int hide_accept_guard(int listener, uid_t expected_uid) {
    int fd = accept(listener, NULL, NULL);
    if (fd < 0) return -1;
    uid_t uid;
    gid_t gid;
    int enabled = 1;
    if (getpeereid(fd, &uid, &gid) == 0 && uid == expected_uid &&
        fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 &&
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &enabled, sizeof(enabled)) == 0) return fd;
    close(fd);
    return -1;
}
