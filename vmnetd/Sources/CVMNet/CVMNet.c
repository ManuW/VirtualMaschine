#include "CVMNet.h"

#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uuid/uuid.h>
#include <vmnet/vmnet.h>
#include <xpc/xpc.h>

#define CVMNET_READ_BATCH 64

struct CVMNetHandle {
    interface_ref iface;
    dispatch_queue_t queue;
    dispatch_semaphore_t sem;
    CVMNetPacketCallback callback;
    void *context;
    uint64_t max_packet_size;
    CVMNetStatus status;
    pthread_mutex_t lock;
    atomic_bool stopped;
    // Receive buffers, reused for every event (only touched on `queue`).
    int batch;
    struct vmpktdesc *packets;
    struct iovec *iov;
    uint8_t *buffer;
};

static void destroy_handle(CVMNetHandle *h) {
    free(h->packets);
    free(h->iov);
    free(h->buffer);
    if (h->queue != NULL) dispatch_release(h->queue);
    if (h->sem != NULL) dispatch_release(h->sem);
    pthread_mutex_destroy(&h->lock);
    free(h);
}

static void stop_interface(CVMNetHandle *h) {
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    vmnet_return_t r = vmnet_stop_interface(h->iface, h->queue, ^(vmnet_return_t st) {
        (void)st;
        dispatch_semaphore_signal(sem);
    });
    if (r == VMNET_SUCCESS) dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
    dispatch_release(sem);
}

static void set_error(char *out, size_t out_size, const char *fmt, ...) {
    if (out == NULL || out_size == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(out, out_size, fmt, ap);
    va_end(ap);
}

static const char *vmnet_status_str(vmnet_return_t v) {
    switch (v) {
    case VMNET_SUCCESS: return "VMNET_SUCCESS";
    case VMNET_FAILURE: return "VMNET_FAILURE";
    case VMNET_MEM_FAILURE: return "VMNET_MEM_FAILURE";
    case VMNET_INVALID_ARGUMENT: return "VMNET_INVALID_ARGUMENT";
    case VMNET_SETUP_INCOMPLETE: return "VMNET_SETUP_INCOMPLETE";
    case VMNET_INVALID_ACCESS: return "VMNET_INVALID_ACCESS";
    case VMNET_PACKET_TOO_BIG: return "VMNET_PACKET_TOO_BIG";
    case VMNET_BUFFER_EXHAUSTED: return "VMNET_BUFFER_EXHAUSTED";
    case VMNET_TOO_MANY_PACKETS: return "VMNET_TOO_MANY_PACKETS";
#ifdef VMNET_SHARING_SERVICE_BUSY
    case VMNET_SHARING_SERVICE_BUSY: return "VMNET_SHARING_SERVICE_BUSY";
#endif
    default: return "VMNET_UNKNOWN";
    }
}

static void copy_xpc_string(xpc_object_t dict, const char *key, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) return;
    out[0] = '\0';
    const char *s = xpc_dictionary_get_string(dict, key);
    if (s != NULL) snprintf(out, out_size, "%s", s);
}

// Reads until vmnet has nothing left: packets beyond the event's estimate would otherwise
// sit there until the next event.
static void handle_packets(CVMNetHandle *h) {
    if (h == NULL || h->callback == NULL) return;

    while (!atomic_load(&h->stopped)) {
        for (int i = 0; i < h->batch; i++) {
            h->iov[i].iov_base = h->buffer + (size_t)i * (size_t)h->max_packet_size;
            h->iov[i].iov_len = (size_t)h->max_packet_size;
            h->packets[i].vm_pkt_size = (size_t)h->max_packet_size;
            h->packets[i].vm_pkt_iov = &h->iov[i];
            h->packets[i].vm_pkt_iovcnt = 1;
            h->packets[i].vm_flags = 0;
        }

        int pktcnt = h->batch;
        vmnet_return_t r = vmnet_read(h->iface, h->packets, &pktcnt);
        if (r != VMNET_SUCCESS || pktcnt <= 0) return;

        for (int i = 0; i < pktcnt; i++) {
            if (h->packets[i].vm_pkt_size > 0 && h->packets[i].vm_pkt_size <= h->max_packet_size) {
                h->callback(h->iov[i].iov_base, h->packets[i].vm_pkt_size, h->context);
            }
        }
    }
}

CVMNetHandle *cvmnet_start(const CVMNetConfig *config,
                           CVMNetPacketCallback callback,
                           void *context,
                           char *error_out,
                           size_t error_out_size) {
    if (config == NULL) {
        set_error(error_out, error_out_size, "config is NULL");
        return NULL;
    }

    CVMNetHandle *h = calloc(1, sizeof(CVMNetHandle));
    if (h == NULL) {
        set_error(error_out, error_out_size, "out of memory");
        return NULL;
    }
    pthread_mutex_init(&h->lock, NULL);
    h->callback = callback;
    h->context = context;
    h->queue = dispatch_queue_create("dev.ai.mawe.vmnetd.vmnet", DISPATCH_QUEUE_SERIAL);
    h->sem = dispatch_semaphore_create(0);
    h->max_packet_size = 1514;

    __block vmnet_return_t start_status = VMNET_FAILURE;
    __block uint64_t max_bytes = 1514;
    __block uint64_t max_read_packets = 0;
    __block CVMNetStatus status = {0};

    vmnet_start_interface_completion_handler_t on_start = ^(vmnet_return_t status_, xpc_object_t param) {
        start_status = status_;
        if (status_ == VMNET_SUCCESS && param != NULL) {
            max_bytes = xpc_dictionary_get_uint64(param, vmnet_max_packet_size_key);
            max_read_packets = xpc_dictionary_get_uint64(param, vmnet_read_max_packets_key);
            copy_xpc_string(param, vmnet_mac_address_key, status.mac_address, sizeof(status.mac_address));
            copy_xpc_string(param, vmnet_start_address_key, status.start_address, sizeof(status.start_address));
            copy_xpc_string(param, vmnet_end_address_key, status.end_address, sizeof(status.end_address));
            copy_xpc_string(param, vmnet_subnet_mask_key, status.subnet_mask, sizeof(status.subnet_mask));
        }
        dispatch_semaphore_signal(h->sem);
    };

    operating_modes_t mode = VMNET_HOST_MODE;
    if (config->mode == CVMNetModeShared) mode = VMNET_SHARED_MODE;
    else if (config->mode == CVMNetModeBridged) mode = VMNET_BRIDGED_MODE;
    else mode = VMNET_HOST_MODE;

    if (!config->enable_dhcp && config->mode != CVMNetModeHostOnly) {
        set_error(error_out, error_out_size, "disabling DHCP is only supported in host-only mode");
        destroy_handle(h);
        return NULL;
    }

    xpc_object_t dict = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(dict, vmnet_operation_mode_key, (uint64_t)mode);

    if (config->mode == CVMNetModeBridged) {
        if (config->bridge_interface == NULL) {
            set_error(error_out, error_out_size, "bridged mode requires bridge_interface");
            xpc_release(dict);
            destroy_handle(h);
            return NULL;
        }
        xpc_dictionary_set_string(dict, vmnet_shared_interface_name_key, config->bridge_interface);
    } else if (!config->enable_dhcp) {
        // A host-only interface with a network identifier joins an isolated network on
        // which vmnet provides no DHCP. The switch is ours, so a random one will do.
        uuid_t network;
        uuid_generate_random(network);
        xpc_dictionary_set_uuid(dict, vmnet_network_identifier_key, network);
        if (config->gateway != NULL && config->mask != NULL) {
            xpc_dictionary_set_string(dict, vmnet_host_ip_address_key, config->gateway);
            xpc_dictionary_set_string(dict, vmnet_host_subnet_mask_key, config->mask);
        }
    } else {
        // vmnet's "start address" is the host/gateway address; the DHCP pool begins one
        // above it.
        if (config->gateway != NULL) {
            xpc_dictionary_set_string(dict, vmnet_start_address_key, config->gateway);
        }
        if (config->dhcp_end != NULL) {
            xpc_dictionary_set_string(dict, vmnet_end_address_key, config->dhcp_end);
        }
        if (config->mask != NULL) {
            xpc_dictionary_set_string(dict, vmnet_subnet_mask_key, config->mask);
        }
    }

    h->iface = vmnet_start_interface(dict, h->queue, on_start);
    dispatch_semaphore_wait(h->sem, DISPATCH_TIME_FOREVER);
    xpc_release(dict);

    if (start_status != VMNET_SUCCESS || h->iface == NULL) {
        set_error(error_out, error_out_size, "vmnet start failed: %s (%d)", vmnet_status_str(start_status), (int)start_status);
        destroy_handle(h);
        return NULL;
    }

    h->max_packet_size = max_bytes > 0 ? max_bytes : 1514;
    h->status = status;
    h->status.max_packet_size = h->max_packet_size;

    h->batch = CVMNET_READ_BATCH;
    if (max_read_packets > 0 && max_read_packets < CVMNET_READ_BATCH) h->batch = (int)max_read_packets;
    h->packets = calloc((size_t)h->batch, sizeof(struct vmpktdesc));
    h->iov = calloc((size_t)h->batch, sizeof(struct iovec));
    h->buffer = malloc((size_t)h->batch * (size_t)h->max_packet_size);
    if (h->packets == NULL || h->iov == NULL || h->buffer == NULL) {
        set_error(error_out, error_out_size, "out of memory");
        stop_interface(h);
        destroy_handle(h);
        return NULL;
    }

    // Register packet callback
    interface_ref iface = h->iface;
    vmnet_return_t er = vmnet_interface_set_event_callback(
        iface,
        VMNET_INTERFACE_PACKETS_AVAILABLE,
        h->queue,
        ^(interface_event_t event_id, xpc_object_t event) {
            (void)event;
            if (event_id != VMNET_INTERFACE_PACKETS_AVAILABLE) return;
            handle_packets(h);
        });

    if (er != VMNET_SUCCESS) {
        set_error(error_out, error_out_size, "vmnet_interface_set_event_callback failed: %s (%d)", vmnet_status_str(er), (int)er);
        stop_interface(h);
        destroy_handle(h);
        return NULL;
    }

    return h;
}

void cvmnet_stop(CVMNetHandle *handle) {
    if (handle == NULL) return;
    pthread_mutex_lock(&handle->lock);
    if (atomic_load(&handle->stopped)) {
        pthread_mutex_unlock(&handle->lock);
        return;
    }
    atomic_store(&handle->stopped, true);
    pthread_mutex_unlock(&handle->lock);

    if (handle->iface != NULL) {
        vmnet_interface_set_event_callback(handle->iface, VMNET_INTERFACE_PACKETS_AVAILABLE, NULL, NULL);
        stop_interface(handle);
    }
    // Let a callback that is still running finish before freeing its buffers.
    dispatch_sync(handle->queue, ^{});
    destroy_handle(handle);
}

bool cvmnet_write(CVMNetHandle *handle, const void *bytes, size_t length, char *error_out, size_t error_out_size) {
    if (handle == NULL || bytes == NULL) {
        set_error(error_out, error_out_size, "invalid arguments");
        return false;
    }
    struct iovec iov;
    iov.iov_base = (void *)bytes;
    iov.iov_len = length;
    struct vmpktdesc pkt;
    memset(&pkt, 0, sizeof(pkt));
    pkt.vm_pkt_size = length;
    pkt.vm_pkt_iov = &iov;
    pkt.vm_pkt_iovcnt = 1;

    int pktcnt = 1;
    vmnet_return_t r = vmnet_write(handle->iface, &pkt, &pktcnt);
    if (r != VMNET_SUCCESS) {
        set_error(error_out, error_out_size, "vmnet_write failed: %s (%d)", vmnet_status_str(r), (int)r);
        return false;
    }
    if (pktcnt != 1) {
        set_error(error_out, error_out_size, "vmnet_write wrote %d packets", pktcnt);
        return false;
    }
    return true;
}

bool cvmnet_get_status(CVMNetHandle *handle, CVMNetStatus *status_out) {
    if (handle == NULL || status_out == NULL) return false;
    *status_out = handle->status;
    return true;
}

uint64_t cvmnet_max_packet_size(CVMNetHandle *handle) {
    if (handle == NULL) return 0;
    return handle->max_packet_size;
}
