/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include <string.h>
#include <stdlib.h>

#include "esp_log.h"

#include "test_custom_transport.h"
#include "rtu_transport.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------- Static variables ---------------------------------*/

static const char *TAG = "test_custom_transport";

/* ----------------------- Standalone custom transport ----------------------*/

static void test_custom_transport_get_tx_frm(mb_trans_base_t *transport, uint8_t **frame_buf)
{
    test_custom_transp_t *transp = __containerof(transport, test_custom_transp_t, base);
    if (transp->spy) {
        transp->spy->get_tx_calls++;
    }
    *frame_buf = transp->tx_buf;
}

static void test_custom_transport_get_rx_frm(mb_trans_base_t *transport, uint8_t **frame_buf)
{
    test_custom_transp_t *transp = __containerof(transport, test_custom_transp_t, base);
    if (transp->spy) {
        transp->spy->get_rx_calls++;
    }
    *frame_buf = transp->rx_buf;
}

static void test_custom_transport_frm_start(mb_trans_base_t *transport)
{
    test_custom_transp_t *transp = __containerof(transport, test_custom_transp_t, base);
    if (transp->spy) {
        transp->spy->start_calls++;
    }
}

static void test_custom_transport_frm_stop(mb_trans_base_t *transport)
{
    test_custom_transp_t *transp = __containerof(transport, test_custom_transp_t, base);
    if (transp->spy) {
        transp->spy->stop_calls++;
    }
}

bool test_custom_transport_frm_delete(mb_trans_base_t *transport)
{
    test_custom_transp_t *transp = __containerof(transport, test_custom_transp_t, base);
    if (transp->spy) {
        transp->spy->delete_calls++;
    }
    mb_port_event_delete(&transp->port);
    free(transp);
    return true;
}

static mb_err_enum_t test_custom_transport_frm_send(mb_trans_base_t *transport, uint8_t slv_addr, const uint8_t *frame_ptr, uint16_t len)
{
    mb_err_enum_t ret = MB_ENOERR;
    MB_RETURN_ON_FALSE((transport && frame_ptr && len), MB_EINVAL, TAG, "incorrect send parameters.");
    return ret;
}

static mb_err_enum_t test_custom_transport_frm_rcv(mb_trans_base_t *transport, uint8_t *rcv_addr_buf, uint8_t **frame_buf, uint16_t *len_buf)
{
    mb_err_enum_t ret = MB_ENOERR;
    MB_RETURN_ON_FALSE((transport && frame_buf && len_buf), MB_EINVAL, TAG, "incorrect receive parameters.");
    *frame_buf = NULL;
    *len_buf = 0;
    return ret;
}

static bool test_custom_transport_frm_is_bcast(mb_trans_base_t *transport)
{
    return false;
}

/* ----------------------- Transport factories ------------------------------*/

static mb_err_enum_t test_custom_transport_create(test_factory_spy_t *spy, mb_trans_base_t **transport)
{
    mb_err_enum_t ret = MB_ENOERR;
    test_custom_transp_t *transp = NULL;

    *transport = NULL;
    spy->factory_calls++;

    if ((spy->behavior == TEST_FACTORY_SUCCEED) || (spy->behavior == TEST_FACTORY_FAIL_WITH_TRANSPORT)) {
        transp = (test_custom_transp_t *)calloc(1, sizeof(test_custom_transp_t));
        MB_RETURN_ON_FALSE((transp), MB_EILLSTATE, TAG, "can not allocate custom transport.");
        transp->spy = spy;
        transp->base.descr.parent_name = "test_custom_transport";
        transp->base.descr.obj_name = "test_custom_transport";
        transp->port.descr.parent_name = "test_custom_port";
        transp->port.descr.obj_name = "test_custom_port";
        ret = mb_port_event_create(&transp->port);
        if (ret != MB_ENOERR) {
            free(transp);
            return ret;
        }
        transp->base.port_obj = &transp->port;
        transp->base.frm_start = test_custom_transport_frm_start;
        transp->base.frm_stop = test_custom_transport_frm_stop;
        transp->base.frm_delete = test_custom_transport_frm_delete;
        transp->base.frm_send = test_custom_transport_frm_send;
        transp->base.frm_rcv = test_custom_transport_frm_rcv;
        transp->base.get_rx_frm = test_custom_transport_get_rx_frm;
        transp->base.get_tx_frm = test_custom_transport_get_tx_frm;
        transp->base.frm_is_bcast = test_custom_transport_frm_is_bcast;
        *transport = &transp->base;
    }

    if ((spy->behavior == TEST_FACTORY_FAIL_WITH_TRANSPORT) || (spy->behavior == TEST_FACTORY_FAIL_NULL_OUT)) {
        ret = spy->fail_err;
    }
    return ret;
}

void test_custom_transport_init(test_factory_spy_t *spy, test_factory_behavior_t behavior, mb_err_enum_t fail_err)
{
    memset(spy, 0, sizeof(test_factory_spy_t));
    spy->behavior = behavior;
    spy->fail_err = fail_err;
}

mb_err_enum_t test_master_custom_factory(const mbc_master_transport_factory_args_t *args, mb_trans_base_t **transport)
{
    test_factory_spy_t *spy = NULL;
    MB_RETURN_ON_FALSE((args && transport && args->user_ctx), MB_EINVAL, TAG, "incorrect factory arguments.");
    spy = (test_factory_spy_t *)args->user_ctx;
    spy->seen_comm_info = args->comm_info;
    spy->seen_parent = args->parent;
    spy->seen_user_ctx = args->user_ctx;
    return test_custom_transport_create(spy, transport);
}

mb_err_enum_t test_slave_custom_factory(const mbc_slave_transport_factory_args_t *args, mb_trans_base_t **transport)
{
    test_factory_spy_t *spy = NULL;
    MB_RETURN_ON_FALSE((args && transport && args->user_ctx), MB_EINVAL, TAG, "incorrect factory arguments.");
    spy = (test_factory_spy_t *)args->user_ctx;
    spy->seen_comm_info = args->comm_info;
    spy->seen_parent = args->parent;
    spy->seen_user_ctx = args->user_ctx;
    return test_custom_transport_create(spy, transport);
}

mb_err_enum_t test_master_delegating_factory(const mbc_master_transport_factory_args_t *args, mb_trans_base_t **transport)
{
    test_factory_spy_t *spy = NULL;
    mb_serial_opts_t serial_opts = {0};
    mb_port_base_t port_parent = {0};
    void *transport_instance = NULL;
    mb_err_enum_t ret = MB_ENOERR;

    MB_RETURN_ON_FALSE((args && transport && args->comm_info && args->user_ctx), MB_EINVAL, TAG, "incorrect factory arguments.");
    spy = (test_factory_spy_t *)args->user_ctx;
    spy->factory_calls++;
    spy->seen_comm_info = args->comm_info;
    spy->seen_parent = args->parent;
    spy->seen_user_ctx = args->user_ctx;

    serial_opts = args->comm_info->ser_opts;
    port_parent.descr.parent_name = "test_delegating_master";
    port_parent.descr.obj_name = "test_delegating_master";
    port_parent.descr.parent = args->parent;
    port_parent.descr.is_master = true;
    transport_instance = &port_parent;
    ret = mbm_rtu_transp_create(&serial_opts, &transport_instance);
    if (ret == MB_ENOERR) {
        *transport = (mb_trans_base_t *)transport_instance;
    }
    return ret;
}

mb_err_enum_t test_slave_delegating_factory(const mbc_slave_transport_factory_args_t *args, mb_trans_base_t **transport)
{
    test_factory_spy_t *spy = NULL;
    mb_serial_opts_t serial_opts = {0};
    mb_port_base_t port_parent = {0};
    void *transport_instance = NULL;
    mb_err_enum_t ret = MB_ENOERR;

    MB_RETURN_ON_FALSE((args && transport && args->comm_info && args->user_ctx), MB_EINVAL, TAG, "incorrect factory arguments.");
    spy = (test_factory_spy_t *)args->user_ctx;
    spy->factory_calls++;
    spy->seen_comm_info = args->comm_info;
    spy->seen_parent = args->parent;
    spy->seen_user_ctx = args->user_ctx;

    serial_opts = args->comm_info->ser_opts;
    port_parent.descr.parent_name = "test_delegating_slave";
    port_parent.descr.obj_name = "test_delegating_slave";
    port_parent.descr.parent = args->parent;
    port_parent.descr.is_master = false;
    transport_instance = &port_parent;
    ret = mbs_rtu_transp_create(&serial_opts, &transport_instance);
    if (ret == MB_ENOERR) {
        *transport = (mb_trans_base_t *)transport_instance;
    }
    return ret;
}

#ifdef __cplusplus
}
#endif
