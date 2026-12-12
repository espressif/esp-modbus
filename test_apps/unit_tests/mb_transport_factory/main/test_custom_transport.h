/*
 * SPDX-FileCopyrightText: 2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "mbcontroller.h"
#include "esp_modbus_master.h"
#include "esp_modbus_slave.h"
#include "transport_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ----------------------- Defines ------------------------------------------*/

#define TEST_CUSTOM_TRANSP_BUF_SIZE     (256)   /*!< Size of the frame buffers of the test transport. */

/**
 * @brief Configurable outcome of the test transport factory.
 *
 */
typedef enum {
    TEST_FACTORY_SUCCEED = 0,        /*!< Allocate the transport and return `MB_ENOERR`. */
    TEST_FACTORY_FAIL_NULL_OUT,       /*!< Return `fail_err` and leave `*transport == NULL`. */
    TEST_FACTORY_OK_BUT_NULL_OUT,    /*!< Return `MB_ENOERR` but leave `*transport == NULL`. */
    TEST_FACTORY_FAIL_WITH_TRANSPORT, /*!< Allocate the transport but return `fail_err`. */
} test_factory_behavior_t;

/**
 * @brief Records how the object and controller layers use the factory and its transport.
 *
 */
typedef struct {
    test_factory_behavior_t behavior;         /*!< Behavior of the factory on the next call. */
    mb_err_enum_t fail_err;                   /*!< Error code returned for the failing behaviors. */
    int factory_calls;                        /*!< Number of factory invocations. */
    const mb_communication_info_t *seen_comm_info; /*!< `comm_info` passed to the factory. */
    void *seen_parent;                        /*!< `parent` passed to the factory. */
    void *seen_user_ctx;                      /*!< `user_ctx` passed to the factory. */
    int get_tx_calls;                         /*!< Number of `get_tx_frm` calls. */
    int get_rx_calls;                         /*!< Number of `get_rx_frm` calls. */
    int start_calls;                          /*!< Number of `frm_start` calls. */
    int stop_calls;                           /*!< Number of `frm_stop` calls. */
    int delete_calls;                         /*!< Number of `frm_delete` calls. */
} test_factory_spy_t;

/**
 * @brief Standalone custom transport which does not use the stock RTU transport or a serial port.
 *
 */
typedef struct {
    mb_trans_base_t base;                     /*!< Base transport interface. */
    mb_port_base_t port;                      /*!< Event backed port object polled by the object layer. */
    test_factory_spy_t *spy;                  /*!< Spy shared with the test. */
    uint8_t tx_buf[TEST_CUSTOM_TRANSP_BUF_SIZE];  /*!< Buffer returned by `get_tx_frm`. */
    uint8_t rx_buf[TEST_CUSTOM_TRANSP_BUF_SIZE];  /*!< Buffer returned by `get_rx_frm`. */
} test_custom_transp_t;

/* ----------------------- Standalone custom transport ----------------------*/

/**
 * @brief Reset the spy and configure the behavior of the next factory call.
 *
 * @note The spy is shared by reference, so it must outlive the transport.
 *
 * @param[in] spy Spy to initialize.
 * @param[in] behavior Behavior for the next factory call.
 * @param[in] fail_err Error code to return for the failing behaviors.
 *
 * @return none
 */
void test_custom_transport_init(test_factory_spy_t *spy, test_factory_behavior_t behavior, mb_err_enum_t fail_err);

/**
 * @brief Master factory creating the standalone custom transport.
 *
 * @param[in] args Factory arguments provided by the object layer.
 * @param[out] transport Created transport.
 *
 * @return `MB_ENOERR` on success; another `mb_err_enum_t` value on failure.
 */
mb_err_enum_t test_master_custom_factory(const mbc_master_transport_factory_args_t *args, mb_trans_base_t **transport);

/**
 * @brief Slave factory creating the standalone custom transport.
 *
 * @param[in] args Factory arguments provided by the object layer.
 * @param[out] transport Created transport.
 *
 * @return `MB_ENOERR` on success; another `mb_err_enum_t` value on failure.
 */
mb_err_enum_t test_slave_custom_factory(const mbc_slave_transport_factory_args_t *args, mb_trans_base_t **transport);

/**
 * @brief `frm_delete` callback of the standalone custom transport.
 *
 * @param[in] transport Transport to delete.
 *
 * @return true on success.
 */
bool test_custom_transport_frm_delete(mb_trans_base_t *transport);

/* ----------------------- Delegating factories ------------------------------*/

/**
 * @brief Master factory delegating to the stock RTU transport.
 *
 * @param[in] args Factory arguments provided by the object layer.
 * @param[out] transport Created transport.
 *
 * @return `MB_ENOERR` on success; another `mb_err_enum_t` value on failure.
 */
mb_err_enum_t test_master_delegating_factory(const mbc_master_transport_factory_args_t *args, mb_trans_base_t **transport);

/**
 * @brief Slave factory delegating to the stock RTU transport.
 *
 * @param[in] args Factory arguments provided by the object layer.
 * @param[out] transport Created transport.
 *
 * @return `MB_ENOERR` on success; another `mb_err_enum_t` value on failure.
 */
mb_err_enum_t test_slave_delegating_factory(const mbc_slave_transport_factory_args_t *args, mb_trans_base_t **transport);

#ifdef __cplusplus
}
#endif
