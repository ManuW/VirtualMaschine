#include "CVMNetSocket.h"

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// XNU installs every passed fd into the receiver even if the control buffer truncates the
// list, so the buffer must hold as many as a control message can carry (~512).
#define CVMNET_MAX_PASSED_FDS 512

ssize_t cvmnet_recvmsg_fd(int sockfd, void *buf, size_t len, int *received_fd_out) {
    if (received_fd_out) *received_fd_out = -1;

    struct iovec iov;
    iov.iov_base = buf;
    iov.iov_len = len;

    char cmsgbuf[CMSG_SPACE(sizeof(int) * CVMNET_MAX_PASSED_FDS)];

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsgbuf;
    msg.msg_controllen = sizeof(cmsgbuf);

    ssize_t n = recvmsg(sockfd, &msg, 0);
    if (n < 0) return n;

    // Return the first fd, close all others.
    int first = -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    for (; cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) continue;
        size_t count = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        for (size_t i = 0; i < count; i++) {
            int fd;
            memcpy(&fd, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
            if (first < 0) first = fd;
            else close(fd);
        }
    }

    if (n == 0 || (msg.msg_flags & MSG_CTRUNC) || received_fd_out == NULL) {
        if (first >= 0) close(first);
        if (msg.msg_flags & MSG_CTRUNC) {
            errno = EMSGSIZE;
            return -1;
        }
        return n;
    }

    *received_fd_out = first;
    return n;
}

ssize_t cvmnet_sendmsg_fd(int sockfd, const void *buf, size_t len, int fd_to_send) {
    struct iovec iov;
    iov.iov_base = (void *)buf;
    iov.iov_len = len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    char cmsgbuf[CMSG_SPACE(sizeof(int))];
    if (fd_to_send >= 0) {
        memset(cmsgbuf, 0, sizeof(cmsgbuf));
        msg.msg_control = cmsgbuf;
        msg.msg_controllen = sizeof(cmsgbuf);
        struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = SOL_SOCKET;
        cmsg->cmsg_type = SCM_RIGHTS;
        cmsg->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg), &fd_to_send, sizeof(int));
        msg.msg_controllen = cmsg->cmsg_len;
    }

    return sendmsg(sockfd, &msg, 0);
}
