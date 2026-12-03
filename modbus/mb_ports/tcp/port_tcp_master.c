/*
 * SPDX-FileCopyrightText: 2021-2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <stdbool.h>
#include <string.h>

#include "port_tcp_common.h"
#include "port_tcp_driver.h"
#include "port_tcp_master.h"
#include "port_tcp_utils.h"

#if (CONFIG_FMB_COMM_MODE_TCP_EN)

typedef struct {
    mb_port_base_t base;
    // TCP communication properties
    mb_tcp_opts_t tcp_opts;
    uint8_t ptemp_buf[MB_TCP_BUFF_MAX_SIZE];
    port_driver_t *drv_obj;
    bool initial_connect_done;
} mbm_tcp_port_t;

/* ----------------------- Static variables & functions ----------------------*/
static const char *TAG = "mb_port.tcp.master";
static uint64_t mbm_port_tcp_sync_event(void *inst, mb_sync_event_t sync_event);
bool mbm_port_timer_expired(void *inst);
extern int port_scan_addr_string(char *buffer, mb_uid_info_t *info_ptr);

static esp_err_t mbm_port_tcp_register_handlers(void *ctx)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    esp_err_t ret = ESP_ERR_INVALID_STATE;

    ret = mb_drv_register_handler(drv_obj, MB_EVENT_READY_NUM, mbm_on_ready);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_READY);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_OPEN_NUM, mbm_on_open);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_OPEN);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_RESOLVE_NUM, mbm_on_resolve);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_RESOLVE);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_CONNECT_NUM, mbm_on_connect);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_CONNECT);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_ERROR_NUM, mbm_on_error);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_ERROR);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_SEND_DATA_NUM, mbm_on_send_data);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_SEND_DATA);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_RECV_DATA_NUM, mbm_on_recv_data);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_RECV_DATA);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_CLOSE_NUM, mbm_on_close);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_CLOSE);
    ret = mb_drv_register_handler(drv_obj, MB_EVENT_TIMEOUT_NUM, mbm_on_timeout);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_TIMEOUT);
    return ESP_OK;
}

static esp_err_t mbm_port_tcp_unregister_handlers(void *ctx)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    esp_err_t ret = ESP_ERR_INVALID_STATE;
    ESP_LOGD(TAG, "%p, event handler %p, unregister.", drv_obj, drv_obj->event_handler);

    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_READY_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_READY);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_OPEN_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_OPEN);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_RESOLVE_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_RESOLVE);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_CONNECT_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_CONNECT);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_ERROR_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_ERROR);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_SEND_DATA_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_SEND_DATA);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_RECV_DATA_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_RECV_DATA);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_CLOSE_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_CLOSE);
    ret = mb_drv_unregister_handler(drv_obj, MB_EVENT_TIMEOUT_NUM);
    MB_RETURN_ON_FALSE((ret == ESP_OK), MB_EINVAL, TAG,
                       "%x, mb tcp port event registration failed.", (int)MB_EVENT_TIMEOUT);
    return ESP_OK;
}

mb_err_enum_t mbm_port_tcp_create(mb_tcp_opts_t *tcp_opts, mb_port_base_t **port_obj)
{
    MB_RETURN_ON_FALSE((port_obj && tcp_opts), MB_EINVAL, TAG, "mb tcp port invalid arguments.");
    mbm_tcp_port_t *ptcp = NULL;
    esp_err_t err = ESP_OK;
    mb_err_enum_t ret = MB_EILLSTATE;

    ptcp = (mbm_tcp_port_t *)calloc(1, sizeof(mbm_tcp_port_t));
    MB_GOTO_ON_FALSE(ptcp, MB_EILLSTATE, error, TAG, "mb tcp port creation error.");
    ptcp->drv_obj = NULL;
    CRITICAL_SECTION_INIT(ptcp->base.lock);
    ptcp->base.descr = (*port_obj)->descr;

    err = mb_drv_register(&ptcp->drv_obj);
    MB_GOTO_ON_FALSE(((err == ESP_OK) && ptcp->drv_obj), MB_EILLSTATE, error,
                     TAG, "mb tcp port driver registration failed, err = (%x).", (int)err);
    ptcp->drv_obj->parent = ptcp;

    err = mbm_port_tcp_register_handlers(ptcp->drv_obj);
    MB_GOTO_ON_FALSE(((err == ESP_OK) && ptcp->drv_obj), MB_EILLSTATE, error,
                     TAG, "mb tcp port driver event handlers registration failed, err = (%x).", (int)err);

    ptcp->tcp_opts = *tcp_opts;
    ptcp->drv_obj->network_iface_ptr = tcp_opts->ip_netif_ptr;
    ptcp->drv_obj->mb_proto = tcp_opts->mode;
    ptcp->drv_obj->port = tcp_opts->port;
    ptcp->drv_obj->uid = tcp_opts->uid;
    ptcp->drv_obj->is_master = true;
    ptcp->drv_obj->dns_name = tcp_opts->dns_name;
    ptcp->drv_obj->event_cbs.mb_sync_event_cb = mbm_port_tcp_sync_event;
    ptcp->drv_obj->event_cbs.port_arg = (void *)ptcp;

    ptcp->base.cb.tmr_expired = mbm_port_timer_expired;
    ptcp->base.cb.tx_empty = NULL;
    ptcp->base.cb.byte_rcvd = NULL;
    ptcp->base.arg = (void *)ptcp;

    char **paddr_table = tcp_opts->ip_addr_table;
    MB_GOTO_ON_FALSE((paddr_table && *paddr_table), MB_EILLSTATE, error,
                     TAG, "mb tcp port nodes registration failed %p, %p.", paddr_table, *paddr_table);
    mb_uid_info_t slave_address_info;
    int fd = 0;

    while (*paddr_table) {
        int res = port_scan_addr_string(*paddr_table, &slave_address_info);
        if (res > 0) {
            ESP_LOGD(TAG, "Config: %s, address: %s, port: %d, slave_addr: %d, ip_ver: %s",
                     (char *)*paddr_table, slave_address_info.ip_addr_str, slave_address_info.port,
                     slave_address_info.uid, (slave_address_info.addr_type == MB_IPV4 ? "IPV4" : "IPV6"));
            fd = mb_drv_open(ptcp->drv_obj, slave_address_info, 0);
            if (fd < 0) {
                ESP_LOGE(TAG, "%p, unable to open slave: %s", ptcp->drv_obj, slave_address_info.ip_addr_str);
            } else {
                ESP_LOGD(TAG, "%p, open slave: %d, %s:%d",
                         ptcp->drv_obj, fd, slave_address_info.ip_addr_str, slave_address_info.port);
            }
        } else {
            ESP_LOGE(TAG, "%p, unable to open slave: %s, check configuration.", ptcp->drv_obj, (char *)*paddr_table);
        }
        paddr_table++;
    }

#ifdef MB_MDNS_IS_INCLUDED
    err = port_start_mdns_service(&ptcp->drv_obj->dns_name, true, tcp_opts->uid, ptcp->drv_obj->network_iface_ptr);
    MB_GOTO_ON_FALSE((err == ESP_OK), MB_EILLSTATE, error,
                     TAG, "mb tcp port mdns service init failure.");
#endif

    *port_obj = &(ptcp->base);
    ESP_LOGD(TAG, "created object @%p", ptcp);
    return MB_ENOERR;

error:
    if (ptcp && ptcp->drv_obj) {
#ifdef MB_MDNS_IS_INCLUDED
        port_stop_mdns_service(&ptcp->drv_obj->dns_name);
#endif
        (void)mbm_port_tcp_unregister_handlers(ptcp->drv_obj);
        (void)mb_drv_unregister(ptcp->drv_obj);
        CRITICAL_SECTION_CLOSE(ptcp->base.lock);
        // if the MDNS resolving is enabled, then free it
    }
    free(ptcp);
    return ret;
}

void mbm_port_tcp_delete(mb_port_base_t *inst)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);
    esp_err_t err = MB_EILLSTATE;
    err = mbm_port_tcp_unregister_handlers(port_obj->drv_obj);
    MB_RETURN_ON_FALSE((err == ESP_OK), ;, TAG, "mb tcp port can not unregister handlers.");
#ifdef MB_MDNS_IS_INCLUDED
    port_stop_mdns_service(&port_obj->drv_obj->dns_name);
#endif
    err = mb_drv_unregister(port_obj->drv_obj);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "driver unregister fail, returns (0x%d).", (uint16_t)err);
    }
    CRITICAL_SECTION_CLOSE(inst->lock);
    free(port_obj);
}

void mbm_port_tcp_enable(mb_port_base_t *inst)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);
    (void)mb_drv_start_task(port_obj->drv_obj);
    (void)mb_drv_clear_status_flag(port_obj->drv_obj, MB_FLAG_DISCONNECTED);
    DRIVER_SEND_EVENT(port_obj->drv_obj, MB_EVENT_RESOLVE, UNDEF_FD);
}

void mbm_port_tcp_disable(mb_port_base_t *inst)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);
    // Change the state of all slaves to close
    DRIVER_SEND_EVENT(port_obj->drv_obj, MB_EVENT_CLOSE, UNDEF_FD);
    (void)mb_drv_wait_status_flag(port_obj->drv_obj, MB_FLAG_DISCONNECTED, pdMS_TO_TICKS(MB_RECONNECT_TIME_MS));
}

static bool mbm_node_reconnect_due(const mb_node_info_t *node_ptr)
{
    const int64_t elapsed_us = port_get_timestamp() - node_ptr->send_time;
    return (elapsed_us >= ((int64_t)MB_RECONNECT_TIME_MS * 1000));
}

static void mbm_node_connected(void *ctx, mb_node_info_t *node_ptr)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);

    (void)port_set_blocking(node_ptr, true);
    MB_FD_SET(node_ptr->sock_id, &drv_obj->conn_set);
    mb_drv_lock(ctx);
    drv_obj->node_conn_count++;
    node_ptr->send_time = port_get_timestamp();
    node_ptr->recv_time = node_ptr->send_time;
    mb_drv_unlock(ctx);
    MB_SET_NODE_STATE(node_ptr, MB_SOCK_STATE_CONNECTED);
    (void)port_keep_alive_enable(node_ptr->sock_id, CONFIG_FMB_TCP_KEEP_ALIVE_TOUT_SEC);
    ESP_LOGI(TAG, "%p, slave: #%d, sock:%d, IP: %s, is connected.",
             ctx, node_ptr->index, node_ptr->sock_id, node_ptr->addr_info.ip_addr_str);
    ESP_LOGD(TAG, "Opened/connected: %u, %u.",
             (unsigned)drv_obj->mb_node_open_count, (unsigned)drv_obj->node_conn_count);
    if (drv_obj->mb_node_open_count == drv_obj->node_conn_count) {
        ((mbm_tcp_port_t *)drv_obj->parent)->initial_connect_done = true;
        if (drv_obj->event_cbs.on_conn_done_cb) {
            drv_obj->event_cbs.on_conn_done_cb(drv_obj->event_cbs.arg);
        }
        ESP_LOGI(TAG, "%p, Connected: %u, %u, start polling.",
                 ctx, (unsigned)drv_obj->mb_node_open_count, (unsigned)drv_obj->node_conn_count);
        mb_drv_set_status_flag(ctx, MB_FLAG_CONNECTED);
    } else {
        mb_drv_clear_status_flag(ctx, MB_FLAG_CONNECTED);
    }
}

static void mbm_node_disconnected(void *ctx, mb_node_info_t *node_ptr)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);

    if ((node_ptr->sock_id > 0) && MB_FD_ISSET(node_ptr->sock_id, &drv_obj->conn_set)) {
        MB_FD_CLR(node_ptr->sock_id, &drv_obj->conn_set);
        mb_drv_lock(ctx);
        if (drv_obj->node_conn_count) {
            drv_obj->node_conn_count--;
        }
        mb_drv_unlock(ctx);
    }
    port_close_connection(node_ptr);
    if (drv_obj->node_conn_count != drv_obj->mb_node_open_count) {
        mb_drv_clear_status_flag(ctx, MB_FLAG_CONNECTED);
    }
}

static void mbm_do_connect_phase(void *ctx, mb_node_info_t *node_ptr)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_sock_state_t state;
    err_t err;

    if (!node_ptr || !MB_FD_ISSET(node_ptr->index, &drv_obj->open_set)) {
        return;
    }
    state = MB_GET_NODE_STATE(node_ptr);
    if (state >= MB_SOCK_STATE_CONNECTED || state < MB_SOCK_STATE_RESOLVED) {
        return;
    }
    if ((state == MB_SOCK_STATE_CONNECTING) && (node_ptr->sock_id > 0) && mbm_node_reconnect_due(node_ptr)) {
        ESP_LOGW(TAG, "%p, slave: #%d, connect timeout, retry.", ctx, node_ptr->index);
        mbm_node_disconnected(ctx, node_ptr);
        node_ptr->send_time = port_get_timestamp();
        return;
    }
    if ((state == MB_SOCK_STATE_CONNECTING) && (node_ptr->sock_id > 0)) {
        err = port_check_alive(node_ptr, MB_TCP_CHECK_ALIVE_TOUT_MS);
    } else {
        ESP_LOGD(TAG, "%p, connection phase, slave: #%d(%d) [%s].",
                 ctx, node_ptr->index, node_ptr->sock_id, node_ptr->addr_info.ip_addr_str);
        err = port_connect(ctx, node_ptr);
    }
    switch (err) {
    case ERR_OK:
        mbm_node_connected(ctx, node_ptr);
        break;
    case ERR_INPROGRESS:
        if (MB_GET_NODE_STATE(node_ptr) != MB_SOCK_STATE_CONNECTING) {
            ESP_LOGD(TAG, "%p, slave: #%d, sock:%d, IP:%s, connection is in progress.",
                     ctx, node_ptr->index, node_ptr->sock_id, node_ptr->addr_info.ip_addr_str);
            MB_SET_NODE_STATE(node_ptr, MB_SOCK_STATE_CONNECTING);
            node_ptr->send_time = port_get_timestamp();
        }
        break;
    default:
        ESP_LOGW(TAG, "Modbus connection phase, slave: %d (%s), connection error (%d).",
                 node_ptr->index, node_ptr->addr_info.ip_addr_str, (int)err);
        mbm_node_disconnected(ctx, node_ptr);
        node_ptr->send_time = port_get_timestamp();
        break;
    }
}

static void mbm_kick_node_connection(void *ctx, mb_node_info_t *node_ptr)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_sock_state_t state;

    if (!node_ptr || !MB_FD_ISSET(node_ptr->index, &drv_obj->open_set)) {
        return;
    }
    state = MB_GET_NODE_STATE(node_ptr);
    if ((state >= MB_SOCK_STATE_CONNECTED) || !mbm_node_reconnect_due(node_ptr)) {
        return;
    }
    if (state == MB_SOCK_STATE_CONNECTING) {
        DRIVER_SEND_EVENT(ctx, MB_EVENT_CONNECT, node_ptr->index);
        return;
    }
    node_ptr->send_time = port_get_timestamp();
    if (state == MB_SOCK_STATE_OPENED) {
        DRIVER_SEND_EVENT(ctx, MB_EVENT_RESOLVE, node_ptr->index);
    } else {
        DRIVER_SEND_EVENT(ctx, MB_EVENT_CONNECT, node_ptr->index);
    }
}

static void mbm_progress_pending_connections(void *ctx)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_status_flags_t status = mb_drv_wait_status_flag(drv_obj, MB_FLAG_DISCONNECTED, 0);

    if (status & MB_FLAG_DISCONNECTED) {
        return;
    }
    for (int fd = 0; fd < MB_MAX_FDS; fd++) {
        mb_node_info_t *node_ptr = mb_drv_get_node(drv_obj, fd);
        if (!node_ptr || !MB_FD_ISSET(node_ptr->index, &drv_obj->open_set)) {
            continue;
        }
        mb_sock_state_t state = MB_GET_NODE_STATE(node_ptr);
        if (state >= MB_SOCK_STATE_CONNECTED) {
            continue;
        }
        if (state == MB_SOCK_STATE_CONNECTING) {
            mbm_do_connect_phase(ctx, node_ptr);
            continue;
        }
        if (!mbm_node_reconnect_due(node_ptr)) {
            continue;
        }
        node_ptr->send_time = port_get_timestamp();
        if (state == MB_SOCK_STATE_OPENED) {
            DRIVER_SEND_EVENT(ctx, MB_EVENT_RESOLVE, node_ptr->index);
        } else {
            mbm_do_connect_phase(ctx, node_ptr);
        }
    }
}

bool mbm_port_tcp_recv_data(mb_port_base_t *inst, uint8_t **frame, uint16_t *length)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);

    mb_node_info_t *info_ptr = port_obj->drv_obj->mb_node_curr;
    MB_RETURN_ON_FALSE((info_ptr), false, TAG, "incorrect current slave pointer.");
    bool status = false;

    ssize_t read_len = mb_drv_read(port_obj->drv_obj, info_ptr->fd, port_obj->ptemp_buf, MB_BUFFER_SIZE);
    size_t sz = (read_len > 0) ? (size_t)read_len : 0;
    if (sz > MB_TCP_FUNC) {
        uint16_t tid_counter = MB_TCP_MBAP_GET_FIELD(port_obj->ptemp_buf, MB_TCP_TID);
        if (tid_counter == (info_ptr->tid_counter - 1)) {
            *frame = port_obj->ptemp_buf;
            *length = (uint16_t)sz;
            ESP_LOGD(TAG, "%p, "MB_NODE_FMT(", get packet TID: 0x%04" PRIx16 ":0x%04" PRIx16 ", %p."),
                     port_obj->drv_obj, info_ptr->index, info_ptr->sock_id, info_ptr->addr_info.ip_addr_str,
                     (unsigned)tid_counter, (unsigned)info_ptr->tid_counter, *frame);
            uint64_t time = (uint64_t)(port_get_timestamp() - info_ptr->send_time);
            ESP_LOGD(TAG, "%p, "MB_NODE_FMT(", processing time[us] = %ju."), port_obj->drv_obj, info_ptr->index,
                     info_ptr->sock_id, info_ptr->addr_info.ip_addr_str, time);
            status = true;
        } else {
            ESP_LOGE(TAG, "%p, "MB_NODE_FMT(", drop packet TID: 0x%04" PRIx16 ":0x%04" PRIx16 ", %p."),
                     port_obj->drv_obj, info_ptr->index, info_ptr->sock_id,
                     info_ptr->addr_info.ip_addr_str, (unsigned)tid_counter, (unsigned)info_ptr->tid_counter, *frame);
        }
    }
    return status;
}

bool mbm_port_tcp_send_data(mb_port_base_t *inst, uint8_t address, uint8_t *frame, uint16_t length)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);

    bool frame_sent = false;
    if (!frame || length > MB_TCP_BUFF_MAX_SIZE || length < MB_TCP_FUNC) {
        ESP_LOGE(TAG, "Invalid TCP send: frame %p, length %u (allowed %d..%d)", frame, (unsigned)length,
                 MB_TCP_FUNC, MB_TCP_BUFF_MAX_SIZE);
        return false;
    }
    // get slave descriptor from its address
    mb_node_info_t *info_ptr = mb_drv_get_node_info_from_addr(port_obj->drv_obj, address);

    bool connections_ready = port_obj->tcp_opts.start_disconnected ||
                             (bool)mb_drv_wait_status_flag(port_obj->drv_obj, MB_FLAG_CONNECTED, pdMS_TO_TICKS(MB_RECONNECT_TIME_MS));

    if (!connections_ready || !info_ptr || (MB_GET_NODE_STATE(info_ptr) < MB_SOCK_STATE_CONNECTED)) {
        if (info_ptr) {
            mbm_kick_node_connection(port_obj->drv_obj, info_ptr);
        }
        ESP_LOGD(TAG, "The node UID #%d, is not connected.", address);
        return false;
    }

    // Apply TID field to the frame before send
    MB_TCP_MBAP_SET_FIELD(frame, MB_TCP_TID, info_ptr->tid_counter);
    frame[MB_TCP_UID] = (uint8_t)(info_ptr->addr_info.uid);

    ESP_LOGD(TAG, "%p,  send fd: %d, sock_id: %d[%s], %p, len: %d",
             port_obj->drv_obj, info_ptr->fd, info_ptr->sock_id, info_ptr->addr_info.ip_addr_str, frame, length);

    // Write data to the modbus driver send queue of the slave
    int write_length = mb_drv_write(port_obj->drv_obj, info_ptr->fd, frame, length);
    if (write_length > 0) {
        frame_sent = true;
    } else {
        ESP_LOGE(TAG, "mbm_write fail, returns %d.", write_length);
    }
    // mb_port_timer_respond_timeout_enable(inst); // the timer is set in the transport

    return frame_sent;
}

void mbm_port_tcp_set_conn_cb(mb_port_base_t *inst, void *conn_fp, void *arg)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);
    mb_drv_set_cb(port_obj->drv_obj, conn_fp, arg);
}

// Timer handler to check timeout of socket response
bool mbm_port_timer_expired(void *inst)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);
    bool need_poll = false;
    BaseType_t task_unblocked;
    mb_event_info_t mb_event;
    esp_err_t err = ESP_FAIL;

    ESP_EARLY_LOGD(TAG, "Timer timeout event: %p", inst);
    mb_port_timer_disable(inst);
    // If timer mode is respond timeout, the master event then turns EV_MASTER_EXECUTE status.
    if (mb_port_get_cur_timer_mode(inst) == MB_TMODE_RESPOND_TIMEOUT) {
        // It is now to check solution.
        mb_event.event_id = MB_EVENT_TIMEOUT;
        mb_event.opt_fd = (int16_t)port_obj->drv_obj->curr_node_index;
        err = esp_event_isr_post_to(port_obj->drv_obj->event_loop_hdl, MB_EVENT_BASE(port_obj->drv_obj),
                                    (int32_t)MB_EVENT_TIMEOUT, (void *)&mb_event, sizeof(mb_event_info_t *), &task_unblocked);
        if (err != ESP_OK) {
            ESP_EARLY_LOGE(TAG, "Timeout event send error: %d", err);
        }
        need_poll = task_unblocked;
        mb_port_event_set_err_type(inst, EV_ERROR_RESPOND_TIMEOUT);
        need_poll = mb_port_event_post(inst, EVENT(EV_ERROR_PROCESS));
    }
    return need_poll;
}

mb_uid_info_t *mbm_port_tcp_get_slave_info(mb_port_base_t *inst, uint8_t uid, mb_sock_state_t exp_state)
{
    mbm_tcp_port_t *port_obj = __containerof(inst, mbm_tcp_port_t, base);
    mb_uid_info_t *addr_info = NULL;
    mb_node_info_t *node_ptr = mb_drv_get_node_info_from_addr(port_obj->drv_obj, uid);
    if (!node_ptr) {
        ESP_LOGE(TAG, "Node (uid=%u) is unreachable.", uid);
        return NULL;
    }
    if (MB_GET_NODE_STATE(node_ptr) >= exp_state) {
        addr_info = &node_ptr->addr_info;
    } else {
        ESP_LOGD(TAG, "Node #%d (uid=%u) is unreachable.", node_ptr->index, node_ptr->addr_info.uid);
        mbm_kick_node_connection(port_obj->drv_obj, node_ptr);
    }

    return addr_info;
}

static uint64_t mbm_port_tcp_sync_event(void *inst, mb_sync_event_t sync_event)
{
    switch (sync_event) {
    case MB_SYNC_EVENT_RECV_OK:
        mb_port_event_set_err_type(inst, EV_ERROR_INIT);
        mb_port_event_post(inst, EVENT(EV_FRAME_RECEIVED));
        break;

    case MB_SYNC_EVENT_RECV_FAIL:
        mb_port_event_set_err_type(inst, EV_ERROR_RECEIVE_DATA);
        mb_port_event_post(inst, EVENT(EV_ERROR_PROCESS));
        break;

    case MB_SYNC_EVENT_SEND_OK:
        mb_port_event_post(inst, EVENT(EV_FRAME_SENT));
        break;
    default:
        break;
    }
    return mb_port_get_trans_id(inst);
}

MB_EVENT_HANDLER(mbm_on_ready)
{
    // The driver is registered
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
}

MB_EVENT_HANDLER(mbm_on_open)
{
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
}

MB_EVENT_HANDLER(mbm_on_resolve)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);

    if (MB_CHECK_FD_RANGE(event_info->opt_fd)) {
        ESP_LOGD(TAG, "%p, Node: %d, resolve.", ctx, (int)event_info->opt_fd);
        // The mdns is not used in the main app, then can use manually defined IPs
        int fd = event_info->opt_fd;
        mb_node_info_t *pslave = mb_drv_get_node(drv_obj, fd);
        if (pslave && (MB_GET_NODE_STATE(pslave) == MB_SOCK_STATE_OPENED)
                && MB_FD_ISSET(pslave->index, &drv_obj->open_set)) {
            mb_status_flags_t status = mb_drv_wait_status_flag(drv_obj, MB_FLAG_DISCONNECTED, 0);
            if ((status & MB_FLAG_DISCONNECTED)) {
                ESP_LOGV(TAG, "%p, slave: %d, sock: %d, IP:%s, disconnected.",
                         ctx, (int)pslave->index, (int)pslave->sock_id, pslave->addr_info.ip_addr_str);
                return;
            }
            // The slave IP is defined manually
            if (port_check_host_addr(pslave->addr_info.node_name_str, NULL)) {
                pslave->addr_info.ip_addr_str = pslave->addr_info.node_name_str;
                ESP_LOGD(TAG, "%p, slave: %d, IP address [%s], added to connection list.", ctx, (int)fd, pslave->addr_info.ip_addr_str);
                MB_SET_NODE_STATE(pslave, MB_SOCK_STATE_RESOLVED);
                DRIVER_SEND_EVENT(ctx, MB_EVENT_CONNECT, pslave->index);
            } else {
#ifdef MB_MDNS_IS_INCLUDED
                int ret = port_resolve_mdns_host(pslave->addr_info.node_name_str, &pslave->addr_info.ip_addr_str);
                if (ret > 0) {
                    ESP_LOGI(TAG, "%p, slave: %d, resolved with IP:%s.", ctx, (int)fd, pslave->addr_info.ip_addr_str);
                    MB_SET_NODE_STATE(pslave, MB_SOCK_STATE_RESOLVED);
                    DRIVER_SEND_EVENT(ctx, MB_EVENT_CONNECT, pslave->index);
                } else if (!((mbm_tcp_port_t *)drv_obj->parent)->initial_connect_done) {
                    pslave->send_time = port_get_timestamp() - ((int64_t)MB_RECONNECT_TIME_MS * 1000);
                }
#else
                ESP_LOGE(TAG, "%p, slave: %d, IP:%s, mdns service is not supported.", ctx, (int)fd, pslave->addr_info.node_name_str);
#endif
            }
        }
    } else if (event_info->opt_fd < 0) {
        // Todo: query for services is removed from this version
        // #ifdef MB_MDNS_IS_INCLUDED
        //         // If the mDNS feature support is enabled, use it to resolve the slave IP
        //         res = mb_drv_resolve_mdns_service(ctx, "_modbus", "_tcp", drv_obj->addr_type);
        //         ESP_LOGD(TAG, "%p, use mdns to resolve slave: %d, resolved: %d devices.", ctx, (int)event_info->opt_fd, res);
        // #else
        for (int fd = 0; fd < drv_obj->mb_node_open_count; fd++) {
            mb_node_info_t *pslave = mb_drv_get_node(drv_obj, fd);
            if (pslave && (MB_GET_NODE_STATE(pslave) == MB_SOCK_STATE_OPENED)
                    && MB_FD_ISSET(pslave->index, &drv_obj->open_set)) {
                DRIVER_SEND_EVENT(ctx, MB_EVENT_RESOLVE, pslave->index);
            }
            mb_drv_check_suspend_shutdown(ctx);
        }
        // #endif
    }
}

MB_EVENT_HANDLER(mbm_on_connect)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
    if (MB_CHECK_FD_RANGE(event_info->opt_fd)) {
        mbm_do_connect_phase(ctx, mb_drv_get_node(drv_obj, event_info->opt_fd));
    } else {
        for (int node = 0; node < MB_TCP_PORT_MAX_CONN; node++) {
            mb_node_info_t *node_ptr = mb_drv_get_node(drv_obj, node);
            if (node_ptr && (MB_GET_NODE_STATE(node_ptr) < MB_SOCK_STATE_CONNECTED)
                    && (MB_GET_NODE_STATE(node_ptr) >= MB_SOCK_STATE_RESOLVED)
                    && MB_FD_ISSET(node, &drv_obj->open_set)) {
                mbm_do_connect_phase(ctx, node_ptr);
            }
            mb_drv_check_suspend_shutdown(ctx);
        }
    }
}

MB_EVENT_HANDLER(mbm_on_error)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    mb_node_info_t *node_ptr = NULL;
    if (MB_CHECK_FD_RANGE(event_info->opt_fd)) {
        mb_drv_check_suspend_shutdown(ctx);
        mb_status_flags_t status = mb_drv_wait_status_flag(drv_obj, MB_FLAG_DISCONNECTED, 1);
        if ((status & MB_FLAG_DISCONNECTED)) {
            ESP_LOGE(TAG, "%p, node: %d, is in disconnected state.", ctx, (int)event_info->opt_fd);
            mb_drv_clear_status_flag(ctx, MB_FLAG_CONNECTED);
            return;
        }
        node_ptr = mb_drv_get_node(drv_obj, event_info->opt_fd);
        if (!node_ptr || (MB_GET_NODE_STATE(node_ptr) < MB_SOCK_STATE_CONNECTED)) {
            return;
        }
        ESP_LOGW(TAG, "%p, "MB_NODE_FMT(", error handling."), ctx, (int)node_ptr->fd,
                 (int)node_ptr->sock_id, node_ptr->addr_info.ip_addr_str);
        ESP_LOGE(TAG, "Node: %d, try to repair lost connection, err= %d",
                 (int)event_info->opt_fd, (int)event_info->opt_val);
        mbm_node_disconnected(ctx, node_ptr);
        node_ptr->send_time = port_get_timestamp();
        DRIVER_SEND_EVENT(ctx, MB_EVENT_RESOLVE, node_ptr->index);
    } else if (event_info->opt_fd < 0) {
        // send resolve event to all slaves
        for (int fd = 0; fd < drv_obj->mb_node_open_count; fd++) {
            mb_drv_check_suspend_shutdown(ctx);
            mb_node_info_t *pslave = mb_drv_get_node(drv_obj, fd);
            if (pslave && (MB_GET_NODE_STATE(pslave) == MB_SOCK_STATE_OPENED)
                    && MB_FD_ISSET(pslave->index, &drv_obj->open_set)) {
                DRIVER_SEND_EVENT(ctx, MB_EVENT_RESOLVE, pslave->index);
            }
        }
    }
}

MB_EVENT_HANDLER(mbm_on_send_data)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
    mb_drv_check_suspend_shutdown(ctx);
    mb_node_info_t *info_ptr = mb_drv_get_node(drv_obj, event_info->opt_fd);
    if (info_ptr && !queue_is_empty(info_ptr->tx_queue)) {
        uint8_t tx_buffer[MB_TCP_BUFF_MAX_SIZE] = {0};
        ESP_LOGD(TAG, "%p, get info: %d, sock_id: %d, queue_state: %d, state: %d.",
                 ctx, (int)event_info->opt_fd, (int)info_ptr->sock_id,
                 (int)queue_is_empty(info_ptr->tx_queue), (int)MB_GET_NODE_STATE(info_ptr));
        ssize_t popped = queue_pop(info_ptr->tx_queue, tx_buffer, sizeof(tx_buffer), NULL);
        if (popped < 0) {
            ESP_LOGE(TAG, "%p, "MB_NODE_FMT(", tx queue pop failed."),
                     ctx, (int)info_ptr->index, (int)info_ptr->sock_id, info_ptr->addr_info.ip_addr_str);
            return;
        }
        size_t sz = (size_t)popped;
        if (sz == 0 || sz > sizeof(tx_buffer)) {
            ESP_LOGE(TAG, "%p, "MB_NODE_FMT(", bad tx frame size %u."),
                     ctx, (int)info_ptr->index, (int)info_ptr->sock_id, info_ptr->addr_info.ip_addr_str,
                     (unsigned)sz);
            return;
        }
        if (MB_GET_NODE_STATE(info_ptr) < MB_SOCK_STATE_CONNECTED) {
            // if slave is not connected, drop data.
            ESP_LOGE(TAG, "%p, "MB_NODE_FMT(", is invalid, drop send data."),
                     ctx, (int)info_ptr->index, (int)info_ptr->sock_id, info_ptr->addr_info.ip_addr_str);
            return;
        }
        int ret = port_write_poll(info_ptr, tx_buffer, (uint16_t)sz, MB_TCP_SEND_TIMEOUT_MS);
        if (ret < 0) {
            ESP_LOGE(TAG, "%p, "MB_NODE_FMT(", send data failure, err(errno) = %d(%u)."),
                     ctx, (int)info_ptr->index, (int)info_ptr->sock_id,
                     info_ptr->addr_info.ip_addr_str, (int)ret, (unsigned)errno);
            DRIVER_SEND_EVENT(ctx, MB_EVENT_ERROR, info_ptr->index);
            info_ptr->error = ret;
        } else {
            ESP_LOGD(TAG, "%p, "MB_NODE_FMT(", send data successful: TID:0x%04x, %d (bytes), errno %d"),
                     ctx, (int)info_ptr->index, (int)info_ptr->sock_id,
                     info_ptr->addr_info.ip_addr_str, (unsigned)info_ptr->tid_counter, (int)ret, (unsigned)errno);
            info_ptr->error = 0;
            // Every successful write increase TID counter
            if (info_ptr->tid_counter < (USHRT_MAX - 1)) {
                info_ptr->tid_counter++;
            } else {
                info_ptr->tid_counter = (uint16_t)(info_ptr->index << 8U);
            }
        }
        mb_drv_lock(ctx);
        drv_obj->mb_node_curr = info_ptr;
        drv_obj->curr_node_index = (uint16_t)info_ptr->index;
        info_ptr->send_time = port_get_timestamp();
        info_ptr->send_counter = (info_ptr->send_counter < (USHRT_MAX - 1)) ? (uint16_t)(info_ptr->send_counter + 1) : 0;
        mb_drv_unlock(ctx);
        // Get send buffer from stack
        ESP_LOG_BUFFER_HEX_LEVEL("SENT", tx_buffer, (uint16_t)sz, ESP_LOG_DEBUG);
    }
}

MB_EVENT_HANDLER(mbm_on_recv_data)
{
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
    uint8_t buf[MB_TCP_BUFF_MAX_SIZE] = {0};
    mb_drv_check_suspend_shutdown(ctx);
    // Get frame from queue, check for correctness, push back correct frame and generate receive condition.
    // Removes incorrect or expired frames from the queue, leave just correct one then sent sync event
    mb_node_info_t *node_ptr = mb_drv_get_node(drv_obj, event_info->opt_fd);
    if (node_ptr) {
        ESP_LOGD(TAG, "%p, slave #%d(%d) [%s], receive data ready.", ctx, (int)event_info->opt_fd,
                 (int)node_ptr->sock_id, node_ptr->addr_info.ip_addr_str);
        while (!queue_is_empty(node_ptr->rx_queue)) {
            ssize_t popped = queue_pop(node_ptr->rx_queue, buf, MB_TCP_BUFF_MAX_SIZE, NULL);
            if (popped < 0) {
                break;
            }
            size_t sz = (size_t)popped;
            if ((sz > MB_TCP_FUNC) && (sz <= sizeof(buf))) {
                uint16_t tid = MB_TCP_MBAP_GET_FIELD(buf, MB_TCP_TID);
                ESP_LOGD(TAG, "%p, packet TID: 0x%04" PRIx16 " received.", ctx, tid);
                if (tid == (node_ptr->tid_counter - 1)) {
                    queue_push(node_ptr->rx_queue, buf, sz, NULL);
                    mb_drv_lock(ctx);
                    node_ptr->recv_time = port_get_timestamp();
                    mb_drv_unlock(ctx);
                    // send receive event to modbus object
                    drv_obj->event_cbs.mb_sync_event_cb(drv_obj->event_cbs.port_arg, MB_SYNC_EVENT_RECV_OK);
                    break;
                }
            }
            mb_drv_check_suspend_shutdown(ctx);
        }
    }
}

MB_EVENT_HANDLER(mbm_on_close)
{
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s, fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
    port_driver_t *drv_obj = MB_GET_DRV_PTR(ctx);
    mb_node_info_t *pnode = NULL;
    // if close all sockets event is received
    if (event_info->opt_fd < 0) {
        ESP_LOGD(TAG, "%p, Close all nodes...", ctx);
        (void)mb_drv_clear_status_flag(drv_obj, MB_FLAG_DISCONNECTED);
        for (int fd = 0; fd < MB_MAX_FDS; fd++) {
            mb_node_info_t *pnode = mb_drv_get_node(drv_obj, fd);
            if (pnode && (MB_GET_NODE_STATE(pnode) >= MB_SOCK_STATE_OPENED)
                    && MB_FD_ISSET(pnode->index, &drv_obj->open_set)) {
                // Close node immediately
                MB_SET_NODE_STATE(pnode, MB_SOCK_STATE_READY);
                ESP_LOGD(TAG, "%p, Close node %d, sock #%d.", ctx, fd, pnode->sock_id);
                mb_drv_close(drv_obj, fd);
            }
        }
        (void)mb_drv_set_status_flag(drv_obj, MB_FLAG_DISCONNECTED);
        mb_drv_check_suspend_shutdown(ctx);
    } else if (MB_CHECK_FD_RANGE(event_info->opt_fd)) {
        pnode = mb_drv_get_node(drv_obj, event_info->opt_fd);
        if (pnode && (MB_GET_NODE_STATE(pnode) >= MB_SOCK_STATE_OPENED)) {
            ESP_LOGD(TAG, "%p, Close node %d, sock #%d, intentionally.", ctx, (int)event_info->opt_fd, pnode->sock_id);
            if ((pnode->sock_id < 0) && MB_FD_ISSET(pnode->index, &drv_obj->open_set)) {
                mb_drv_close(drv_obj, event_info->opt_fd);
            }
        }
        mb_drv_check_suspend_shutdown(ctx);
    }
}

MB_EVENT_HANDLER(mbm_on_timeout)
{
    // Socket read/write timeout is triggered
    mb_event_info_t *event_info = (mb_event_info_t *)data;
    ESP_LOGD(TAG, "%s  %s: fd: %d", (char *)base, __func__, (int)event_info->opt_fd);
    mb_drv_check_suspend_shutdown(ctx);
    // Use timeout event to refresh connections pool
    mbm_progress_pending_connections(ctx);
    // Intentionally allow IDLE task to trigger if other tasks do not perform it properly.
    vTaskDelay(1);
}

#endif
