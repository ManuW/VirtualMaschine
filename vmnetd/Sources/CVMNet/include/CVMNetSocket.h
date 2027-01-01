#ifndef CVMNET_SOCKET_H
#define CVMNET_SOCKET_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// Receives bytes and optionally one passed file descriptor via SCM_RIGHTS.
// Returns number of bytes read (>0), 0 on EOF, -1 on error (errno set).
// If a fd was received, *received_fd_out is set to it, otherwise -1.
ssize_t cvmnet_recvmsg_fd(int sockfd, void *buf, size_t len, int *received_fd_out);

// Sends bytes and optionally one file descriptor via SCM_RIGHTS.
// Returns number of bytes sent, or -1 on error.
ssize_t cvmnet_sendmsg_fd(int sockfd, const void *buf, size_t len, int fd_to_send);

#ifdef __cplusplus
}
#endif

#endif
