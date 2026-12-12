/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: CC0-1.0
 */

#include <string.h>

#include "unity.h"
#include "unity_fixture.h"

#include "test_common.h"
#include "test_custom_transport.h"

#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "mb_common.h"
#include "mb_master.h"
#include "mb_slave.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------- Static variables ---------------------------------*/

static test_factory_spy_t s_spy;

// The object layer uses the incoming context as the parent of the created object and
// requires it to be not NULL to register the default command handlers.
static int s_dummy_parent;

/* ----------------------- Helpers ------------------------------------------*/

// Fills a serial communication info structure for the given mode.
static void test_fill_comm_info(mb_communication_info_t *comm_info, mb_mode_type_t mode)
{
    memset(comm_info, 0, sizeof(mb_communication_info_t));
    comm_info->ser_opts.mode = mode;
    comm_info->ser_opts.port = UART_NUM_0;
    comm_info->ser_opts.baudrate = 9600;
    comm_info->ser_opts.parity = UART_PARITY_DISABLE;
    comm_info->ser_opts.uid = 1;
}

/* ----------------------- Master tests -------------------------------------*/

TEST_GROUP(mb_transport_factory_master);

TEST_SETUP(mb_transport_factory_master)
{
    test_common_start();
}
TEST_TEAR_DOWN(mb_transport_factory_master)
{
    test_common_stop();
}

TEST(mb_transport_factory_master, custom_factory_forwards_args_and_wires_transport)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = &s_dummy_parent;
    mb_base_t *base = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_ENOERR, mbm_rtu_create_with_transport(&comm_info, &obj, test_master_custom_factory, &s_spy));
    base = (mb_base_t *)obj;
    TEST_ASSERT_NOT_NULL(base);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL_PTR(&comm_info, s_spy.seen_comm_info);
    TEST_ASSERT_EQUAL_PTR(&s_spy, s_spy.seen_user_ctx);
    TEST_ASSERT_EQUAL_PTR(&s_dummy_parent, s_spy.seen_parent);
    TEST_ASSERT_EQUAL(1, s_spy.get_tx_calls);
    TEST_ASSERT_EQUAL(1, s_spy.get_rx_calls);
    TEST_ASSERT_EQUAL_PTR(&((test_custom_transp_t *)base->transp_obj)->port, base->port_obj);
    TEST_ASSERT_EQUAL_PTR(&((test_custom_transp_t *)base->transp_obj)->base, base->transp_obj);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->delete (base));
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
}

TEST(mb_transport_factory_master, custom_factory_lifecycle_calls_frm_start_stop_delete)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = &s_dummy_parent;
    mb_base_t *base = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_ENOERR, mbm_rtu_create_with_transport(&comm_info, &obj, test_master_custom_factory, &s_spy));
    base = (mb_base_t *)obj;
    TEST_ASSERT_EQUAL(MB_ENOERR, base->enable(base));
    TEST_ASSERT_EQUAL(1, s_spy.start_calls);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->disable(base));
    TEST_ASSERT_EQUAL(1, s_spy.stop_calls);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->delete (base));
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
}

TEST(mb_transport_factory_master, null_factory_falls_back_to_stock_rtu_transport)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = &s_dummy_parent;
    mb_base_t *base = NULL;

    TEST_ASSERT_EQUAL(MB_ENOERR, mbm_rtu_create_with_transport(&comm_info, &obj, NULL, NULL));
    base = (mb_base_t *)obj;
    TEST_ASSERT_NOT_NULL(base);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->delete (base));
}

TEST(mb_transport_factory_master, non_rtu_mode_rejects_factory)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_ASCII);
    void *obj = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbm_rtu_create_with_transport(&comm_info, &obj, test_master_custom_factory, &s_spy));
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
    TEST_ASSERT_NULL(obj);
}

TEST(mb_transport_factory_master, null_comm_info_rejected)
{
    void *obj = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EINVAL, mbm_rtu_create_with_transport(NULL, &obj, test_master_custom_factory, &s_spy));
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
}

TEST(mb_transport_factory_master, null_in_out_obj_rejected)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EINVAL, mbm_rtu_create_with_transport(&comm_info, NULL, test_master_custom_factory, &s_spy));
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
}

TEST(mb_transport_factory_master, factory_error_with_null_transport_fails_cleanly)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = NULL;
    uint32_t inst_counter = mb_port_get_inst_counter();

    test_custom_transport_init(&s_spy, TEST_FACTORY_FAIL_NULL_OUT, MB_EIO);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbm_rtu_create_with_transport(&comm_info, &obj, test_master_custom_factory, &s_spy));
    TEST_ASSERT_NULL(obj);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(0, s_spy.delete_calls);
    TEST_ASSERT_EQUAL(inst_counter, mb_port_get_inst_counter());
}

TEST(mb_transport_factory_master, factory_ok_with_null_transport_fails_cleanly)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = NULL;
    uint32_t inst_counter = mb_port_get_inst_counter();

    test_custom_transport_init(&s_spy, TEST_FACTORY_OK_BUT_NULL_OUT, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbm_rtu_create_with_transport(&comm_info, &obj, test_master_custom_factory, &s_spy));
    TEST_ASSERT_NULL(obj);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(0, s_spy.delete_calls);
    TEST_ASSERT_EQUAL(inst_counter, mb_port_get_inst_counter());
}

TEST(mb_transport_factory_master, factory_error_with_transport_calls_frm_delete)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = NULL;
    uint32_t inst_counter = mb_port_get_inst_counter();

    test_custom_transport_init(&s_spy, TEST_FACTORY_FAIL_WITH_TRANSPORT, MB_EIO);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbm_rtu_create_with_transport(&comm_info, &obj, test_master_custom_factory, &s_spy));
    TEST_ASSERT_NULL(obj);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
    TEST_ASSERT_EQUAL(inst_counter, mb_port_get_inst_counter());
}

/* ----------------------- Master controller tests --------------------------*/

static const mb_parameter_descriptor_t s_master_descriptor = {
    .cid = 0,
    .param_key = "test_param",
    .mb_slave_addr = 1,
    .mb_size = 1,
};

static void test_master_check_lifecycle(void *ctx)
{
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_set_descriptor(ctx, &s_master_descriptor, 1));
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_start(ctx));
    vTaskDelay(pdMS_TO_TICKS(10));
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_stop(ctx));
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_delete(ctx));
}

TEST(mb_transport_factory_master, controller_custom_transport_lifecycle)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_create_serial_with_transport(&comm_info, test_master_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL_PTR(&comm_info, s_spy.seen_comm_info);
    TEST_ASSERT_EQUAL_PTR(&s_spy, s_spy.seen_user_ctx);
    TEST_ASSERT_NOT_NULL(s_spy.seen_parent);
    test_master_check_lifecycle(ctx);
    TEST_ASSERT_EQUAL(1, s_spy.start_calls);
    TEST_ASSERT_EQUAL(1, s_spy.stop_calls);
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
}

TEST(mb_transport_factory_master, controller_delegating_factory_lifecycle)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_create_serial_with_transport(&comm_info, test_master_delegating_factory, &s_spy, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL_PTR(&comm_info, s_spy.seen_comm_info);
    TEST_ASSERT_EQUAL_PTR(&s_spy, s_spy.seen_user_ctx);
    test_master_check_lifecycle(ctx);
}

TEST(mb_transport_factory_master, controller_null_factory_falls_back_to_stock_rtu_transport)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = NULL;

    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_create_serial_with_transport(&comm_info, NULL, NULL, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    test_master_check_lifecycle(ctx);
}

TEST(mb_transport_factory_master, controller_ascii_mode_ignores_factory)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_ASCII);
    void *ctx = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_OK, mbc_master_create_serial_with_transport(&comm_info, test_master_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
    test_master_check_lifecycle(ctx);
}

TEST(mb_transport_factory_master, controller_unsupported_mode_rejected)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_TCP);
    void *ctx = &s_spy;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_ERR_NOT_SUPPORTED, mbc_master_create_serial_with_transport(&comm_info, test_master_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_EQUAL_PTR(&s_spy, ctx);
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
}

TEST(mb_transport_factory_master, controller_factory_failure_cleans_up)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = &s_spy;

    test_custom_transport_init(&s_spy, TEST_FACTORY_FAIL_NULL_OUT, MB_EIO);
    TEST_ASSERT_EQUAL(ESP_ERR_INVALID_STATE, mbc_master_create_serial_with_transport(&comm_info, test_master_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_EQUAL_PTR(&s_spy, ctx);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(0, s_spy.delete_calls);
}

/* ----------------------- Slave tests --------------------------------------*/

TEST_GROUP(mb_transport_factory_slave);

TEST_SETUP(mb_transport_factory_slave)
{
    test_common_start();
}
TEST_TEAR_DOWN(mb_transport_factory_slave)
{
    test_common_stop();
}

TEST(mb_transport_factory_slave, custom_factory_forwards_args_and_wires_transport)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = &s_dummy_parent;
    mb_base_t *base = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_ENOERR, mbs_rtu_create_with_transport(&comm_info, &obj, test_slave_custom_factory, &s_spy));
    base = (mb_base_t *)obj;
    TEST_ASSERT_NOT_NULL(base);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL_PTR(&comm_info, s_spy.seen_comm_info);
    TEST_ASSERT_EQUAL_PTR(&s_spy, s_spy.seen_user_ctx);
    TEST_ASSERT_EQUAL_PTR(&s_dummy_parent, s_spy.seen_parent);
    TEST_ASSERT_EQUAL(1, s_spy.get_tx_calls);
    TEST_ASSERT_EQUAL(0, s_spy.get_rx_calls);
    TEST_ASSERT_EQUAL_PTR(&((test_custom_transp_t *)base->transp_obj)->port, base->port_obj);
    TEST_ASSERT_EQUAL_PTR(&((test_custom_transp_t *)base->transp_obj)->base, base->transp_obj);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->delete (base));
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
}

TEST(mb_transport_factory_slave, custom_factory_lifecycle_calls_frm_start_stop_delete)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = &s_dummy_parent;
    mb_base_t *base = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_ENOERR, mbs_rtu_create_with_transport(&comm_info, &obj, test_slave_custom_factory, &s_spy));
    base = (mb_base_t *)obj;
    TEST_ASSERT_EQUAL(MB_ENOERR, base->enable(base));
    TEST_ASSERT_EQUAL(1, s_spy.start_calls);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->disable(base));
    TEST_ASSERT_EQUAL(1, s_spy.stop_calls);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->delete (base));
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
}

TEST(mb_transport_factory_slave, null_factory_falls_back_to_stock_rtu_transport)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = &s_dummy_parent;
    mb_base_t *base = NULL;

    TEST_ASSERT_EQUAL(MB_ENOERR, mbs_rtu_create_with_transport(&comm_info, &obj, NULL, NULL));
    base = (mb_base_t *)obj;
    TEST_ASSERT_NOT_NULL(base);
    TEST_ASSERT_EQUAL(MB_ENOERR, base->delete (base));
}

TEST(mb_transport_factory_slave, non_rtu_mode_rejects_factory)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_ASCII);
    void *obj = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbs_rtu_create_with_transport(&comm_info, &obj, test_slave_custom_factory, &s_spy));
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
    TEST_ASSERT_NULL(obj);
}

TEST(mb_transport_factory_slave, null_comm_info_rejected)
{
    void *obj = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EINVAL, mbs_rtu_create_with_transport(NULL, &obj, test_slave_custom_factory, &s_spy));
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
}

TEST(mb_transport_factory_slave, factory_error_with_null_transport_fails_cleanly)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = NULL;
    uint32_t inst_counter = mb_port_get_inst_counter();

    test_custom_transport_init(&s_spy, TEST_FACTORY_FAIL_NULL_OUT, MB_EIO);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbs_rtu_create_with_transport(&comm_info, &obj, test_slave_custom_factory, &s_spy));
    TEST_ASSERT_NULL(obj);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(0, s_spy.delete_calls);
    TEST_ASSERT_EQUAL(inst_counter, mb_port_get_inst_counter());
}

TEST(mb_transport_factory_slave, factory_ok_with_null_transport_fails_cleanly)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = NULL;
    uint32_t inst_counter = mb_port_get_inst_counter();

    test_custom_transport_init(&s_spy, TEST_FACTORY_OK_BUT_NULL_OUT, MB_ENOERR);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbs_rtu_create_with_transport(&comm_info, &obj, test_slave_custom_factory, &s_spy));
    TEST_ASSERT_NULL(obj);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(0, s_spy.delete_calls);
    TEST_ASSERT_EQUAL(inst_counter, mb_port_get_inst_counter());
}

TEST(mb_transport_factory_slave, factory_error_with_transport_calls_frm_delete)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *obj = NULL;
    uint32_t inst_counter = mb_port_get_inst_counter();

    test_custom_transport_init(&s_spy, TEST_FACTORY_FAIL_WITH_TRANSPORT, MB_EIO);
    TEST_ASSERT_EQUAL(MB_EILLSTATE, mbs_rtu_create_with_transport(&comm_info, &obj, test_slave_custom_factory, &s_spy));
    TEST_ASSERT_NULL(obj);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
    TEST_ASSERT_EQUAL(inst_counter, mb_port_get_inst_counter());
}

/* ----------------------- Slave controller tests ---------------------------*/

static void test_slave_check_lifecycle(void *ctx)
{
    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_start(ctx));
    vTaskDelay(pdMS_TO_TICKS(10));
    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_stop(ctx));
    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_delete(ctx));
}

TEST(mb_transport_factory_slave, controller_custom_transport_lifecycle)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_create_serial_with_transport(&comm_info, test_slave_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL_PTR(&comm_info, s_spy.seen_comm_info);
    TEST_ASSERT_EQUAL_PTR(&s_spy, s_spy.seen_user_ctx);
    TEST_ASSERT_NOT_NULL(s_spy.seen_parent);
    test_slave_check_lifecycle(ctx);
    TEST_ASSERT_EQUAL(1, s_spy.start_calls);
    TEST_ASSERT_EQUAL(1, s_spy.stop_calls);
    TEST_ASSERT_EQUAL(1, s_spy.delete_calls);
}

TEST(mb_transport_factory_slave, controller_delegating_factory_lifecycle)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_create_serial_with_transport(&comm_info, test_slave_delegating_factory, &s_spy, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL_PTR(&comm_info, s_spy.seen_comm_info);
    TEST_ASSERT_EQUAL_PTR(&s_spy, s_spy.seen_user_ctx);
    test_slave_check_lifecycle(ctx);
}

TEST(mb_transport_factory_slave, controller_null_factory_falls_back_to_stock_rtu_transport)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = NULL;

    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_create_serial_with_transport(&comm_info, NULL, NULL, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    test_slave_check_lifecycle(ctx);
}

TEST(mb_transport_factory_slave, controller_ascii_mode_ignores_factory)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_ASCII);
    void *ctx = NULL;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_OK, mbc_slave_create_serial_with_transport(&comm_info, test_slave_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_NOT_NULL(ctx);
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
    test_slave_check_lifecycle(ctx);
}

TEST(mb_transport_factory_slave, controller_unsupported_mode_rejected)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_TCP);
    void *ctx = &s_spy;

    test_custom_transport_init(&s_spy, TEST_FACTORY_SUCCEED, MB_ENOERR);
    TEST_ASSERT_EQUAL(ESP_ERR_NOT_SUPPORTED, mbc_slave_create_serial_with_transport(&comm_info, test_slave_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_EQUAL_PTR(&s_spy, ctx);
    TEST_ASSERT_EQUAL(0, s_spy.factory_calls);
}

TEST(mb_transport_factory_slave, controller_factory_failure_cleans_up)
{
    mb_communication_info_t comm_info = {0};
    test_fill_comm_info(&comm_info, MB_RTU);
    void *ctx = &s_spy;

    test_custom_transport_init(&s_spy, TEST_FACTORY_FAIL_NULL_OUT, MB_EIO);
    TEST_ASSERT_EQUAL(ESP_ERR_INVALID_STATE, mbc_slave_create_serial_with_transport(&comm_info, test_slave_custom_factory, &s_spy, &ctx));
    TEST_ASSERT_EQUAL_PTR(&s_spy, ctx);
    TEST_ASSERT_EQUAL(1, s_spy.factory_calls);
    TEST_ASSERT_EQUAL(0, s_spy.delete_calls);
}

/* ----------------------- Test group runners -------------------------------*/

TEST_GROUP_RUNNER(mb_transport_factory_master)
{
    RUN_TEST_CASE(mb_transport_factory_master, custom_factory_forwards_args_and_wires_transport);
    RUN_TEST_CASE(mb_transport_factory_master, custom_factory_lifecycle_calls_frm_start_stop_delete);
    RUN_TEST_CASE(mb_transport_factory_master, null_factory_falls_back_to_stock_rtu_transport);
    RUN_TEST_CASE(mb_transport_factory_master, non_rtu_mode_rejects_factory);
    RUN_TEST_CASE(mb_transport_factory_master, null_comm_info_rejected);
    RUN_TEST_CASE(mb_transport_factory_master, null_in_out_obj_rejected);
    RUN_TEST_CASE(mb_transport_factory_master, factory_error_with_null_transport_fails_cleanly);
    RUN_TEST_CASE(mb_transport_factory_master, factory_ok_with_null_transport_fails_cleanly);
    RUN_TEST_CASE(mb_transport_factory_master, factory_error_with_transport_calls_frm_delete);
    RUN_TEST_CASE(mb_transport_factory_master, controller_custom_transport_lifecycle);
    RUN_TEST_CASE(mb_transport_factory_master, controller_delegating_factory_lifecycle);
    RUN_TEST_CASE(mb_transport_factory_master, controller_null_factory_falls_back_to_stock_rtu_transport);
    RUN_TEST_CASE(mb_transport_factory_master, controller_ascii_mode_ignores_factory);
    RUN_TEST_CASE(mb_transport_factory_master, controller_unsupported_mode_rejected);
    RUN_TEST_CASE(mb_transport_factory_master, controller_factory_failure_cleans_up);
}

TEST_GROUP_RUNNER(mb_transport_factory_slave)
{
    RUN_TEST_CASE(mb_transport_factory_slave, custom_factory_forwards_args_and_wires_transport);
    RUN_TEST_CASE(mb_transport_factory_slave, custom_factory_lifecycle_calls_frm_start_stop_delete);
    RUN_TEST_CASE(mb_transport_factory_slave, null_factory_falls_back_to_stock_rtu_transport);
    RUN_TEST_CASE(mb_transport_factory_slave, non_rtu_mode_rejects_factory);
    RUN_TEST_CASE(mb_transport_factory_slave, null_comm_info_rejected);
    RUN_TEST_CASE(mb_transport_factory_slave, factory_error_with_null_transport_fails_cleanly);
    RUN_TEST_CASE(mb_transport_factory_slave, factory_ok_with_null_transport_fails_cleanly);
    RUN_TEST_CASE(mb_transport_factory_slave, factory_error_with_transport_calls_frm_delete);
    RUN_TEST_CASE(mb_transport_factory_slave, controller_custom_transport_lifecycle);
    RUN_TEST_CASE(mb_transport_factory_slave, controller_delegating_factory_lifecycle);
    RUN_TEST_CASE(mb_transport_factory_slave, controller_null_factory_falls_back_to_stock_rtu_transport);
    RUN_TEST_CASE(mb_transport_factory_slave, controller_ascii_mode_ignores_factory);
    RUN_TEST_CASE(mb_transport_factory_slave, controller_unsupported_mode_rejected);
    RUN_TEST_CASE(mb_transport_factory_slave, controller_factory_failure_cleans_up);
}

#ifdef __cplusplus
}
#endif
