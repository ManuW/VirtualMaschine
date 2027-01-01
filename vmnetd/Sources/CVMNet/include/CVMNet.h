#ifndef CVMNET_H
#define CVMNET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "CVMNetSocket.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CVMNetHandle CVMNetHandle;

typedef enum {
    CVMNetModeHostOnly = 1000,
    CVMNetModeShared   = 1001,
    CVMNetModeBridged  = 1002
} CVMNetMode;

typedef struct {
    CVMNetMode mode;
    const char *bridge_interface;   // required for bridged, else NULL
    const char *mask;               // e.g. "255.255.255.0"
    const char *gateway;            // host address, e.g. "192.168.168.1"; DHCP starts above it
    const char *dhcp_end;           // e.g. "192.168.168.254"
    bool enable_dhcp;               // false: no vmnet DHCP (host-only mode only)
} CVMNetConfig;

typedef struct {
    char mac_address[32];
    uint64_t max_packet_size;
    char start_address[64];
    char end_address[64];
    char subnet_mask[64];
} CVMNetStatus;

typedef void (*CVMNetPacketCallback)(const void *bytes, size_t length, void *context);

CVMNetHandle *cvmnet_start(const CVMNetConfig *config,
                           CVMNetPacketCallback callback,
                           void *context,
                           char *error_out,
                           size_t error_out_size);

void cvmnet_stop(CVMNetHandle *handle);

bool cvmnet_write(CVMNetHandle *handle, const void *bytes, size_t length, char *error_out, size_t error_out_size);

bool cvmnet_get_status(CVMNetHandle *handle, CVMNetStatus *status_out);

uint64_t cvmnet_max_packet_size(CVMNetHandle *handle);

#ifdef __cplusplus
}
#endif

#endif
