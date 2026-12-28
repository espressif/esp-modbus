/*
 * SPDX-FileCopyrightText: 2024-2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "esp_log.h"
#include "esp_system.h"

#include "sdkconfig.h"
#include "mbcontroller.h"

#include "esp_idf_version.h"
#include "mb_port_types.h"      // atomic layout and C++ compatibility

#define TEST_PORT_NUM           (uart_port_t)1
#define TEST_SPEED              115200

#define TAG "CPP_TEST"
#define MB_SLAVE_SHORT_ADDRESS  1
#define MB_FUNC_CODE_MAX        42

enum {
    MB_DEVICE_ADDR1 = 1
};

// Enumeration of all supported CIDs for device (used in parameter definition table)
enum {
    CID_DEV_REG0 = 0,
    CID_DEV_STRING
};

#define STR(fieldname) ((const char*)( fieldname ))
#define OPTS(min_val, max_val, step_val) { .opt1 = min_val, .opt2 = max_val, .opt3 = step_val }

static void *pmaster_handle = nullptr;
static void *pslave_handle = nullptr;

// Example Data (Object) Dictionary for Modbus parameters
constexpr mb_parameter_descriptor_t dummy_dict[] = {
    // CID, Name, Units, Modbus addr, register type, Modbus Reg Start Addr, Modbus Reg read length,
    // Instance offset (NA), Instance type, Instance length (bytes), Options (NA), Permissions
    {
        CID_DEV_REG0, STR("MB_hold_reg-0"), STR("Data"), MB_DEVICE_ADDR1, MB_PARAM_HOLDING, 0, 1,
        0, PARAM_TYPE_U16, PARAM_SIZE_U16, OPTS( 0, 0, 0 ), PAR_PERMS_READ_WRITE_TRIGGER
    },
    {
        CID_DEV_STRING, STR("MB_hold_reg string"), STR("String"), MB_DEVICE_ADDR1, MB_PARAM_HOLDING, 2, 30,
        0, PARAM_TYPE_ASCII, 60, OPTS( 0, 0, 0 ), PAR_PERMS_READ_WRITE_TRIGGER
    }
};

// Calculate number of parameters in the table
const uint16_t num_device_parameters = (sizeof(dummy_dict) / sizeof(dummy_dict[0]));

// Modbus serial master initialization
static esp_err_t master_serial_init(void **inst)
{
    mb_communication_info_t comm;
    comm.ser_opts.port = (uart_port_t)TEST_PORT_NUM;
    comm.ser_opts.mode = (mb_comm_mode_t)MB_RTU;
    comm.ser_opts.baudrate = TEST_SPEED;
    comm.ser_opts.parity = MB_PARITY_NONE;
    comm.ser_opts.uid = 0;
    comm.ser_opts.response_tout_ms = 100;
    comm.ser_opts.data_bits = UART_DATA_8_BITS;
    comm.ser_opts.stop_bits = UART_STOP_BITS_1;
    // Initialize Modbus controller
    esp_err_t err = mbc_master_create_serial(&comm, inst);
    MB_RETURN_ON_FALSE((inst), ESP_ERR_INVALID_STATE, TAG,
                       "mbc master initialization fail.");
    MB_RETURN_ON_FALSE((err == ESP_OK), ESP_ERR_INVALID_STATE, TAG,
                       "mbc master initialization fail, returns(0x%x).", (int)err);
    err = mbc_master_set_descriptor(*inst, &dummy_dict[0], num_device_parameters);
    MB_RETURN_ON_FALSE((err == ESP_OK), ESP_ERR_INVALID_STATE, TAG,
                       "mbc master set descriptor fail, returns(0x%x).", (int)err);
    err = mbc_master_start(*inst);
    MB_RETURN_ON_FALSE((err == ESP_OK), ESP_ERR_INVALID_STATE, TAG,
                       "mbc master start fail, returned (0x%x).", (int)err);
    const mb_parameter_descriptor_t *descriptor = nullptr;
    err = mbc_master_get_cid_info(*inst, CID_DEV_REG0, &descriptor);
    MB_RETURN_ON_FALSE(((err != ESP_ERR_NOT_FOUND) && descriptor), ESP_ERR_INVALID_STATE, TAG,
                       "mbc master get descriptor fail, returned (0x%x).", (int)err);
    uint16_t regs[] = {0x1111, 0x2222};
    uint8_t type = 0;
    err = mbc_master_get_parameter(*inst, descriptor->cid, (uint8_t *)&regs[0], &type);
    MB_RETURN_ON_FALSE((err != ESP_ERR_INVALID_STATE), ESP_ERR_INVALID_STATE, TAG,
                       "mbc master get parameter fail, returned (0x%x).", (int)err);
    ESP_LOGI(TAG, "Modbus master stack initialized...");
    return ESP_OK;
}

// Modbus serial slave initialization
static esp_err_t slave_serial_init(void **inst)
{
    mb_register_area_descriptor_t reg_area;
    mb_communication_info_t comm;
    comm.ser_opts.port = (uart_port_t)TEST_PORT_NUM;
    comm.ser_opts.mode = (mb_comm_mode_t)MB_RTU;
    comm.ser_opts.baudrate = TEST_SPEED;
    comm.ser_opts.parity = MB_PARITY_NONE;
    comm.ser_opts.uid = MB_SLAVE_SHORT_ADDRESS;
    comm.ser_opts.response_tout_ms = 100;
    comm.ser_opts.data_bits = UART_DATA_8_BITS;
    comm.ser_opts.stop_bits = UART_STOP_BITS_1;
    // Initialize Modbus controller
    esp_err_t err = mbc_slave_create_serial(&comm, inst);
    MB_RETURN_ON_FALSE(inst, ESP_ERR_INVALID_STATE, TAG,
                       "mbc slave initialization fail.");
    MB_RETURN_ON_FALSE((err == ESP_OK), ESP_ERR_INVALID_STATE, TAG,
                       "mbc slave initialization fail, returns(0x%x).", (int)err);
    uint16_t holding_regs[] = {0x1111, 0x2222, 0x3333, 0x4444};
    reg_area.type = MB_PARAM_HOLDING;
    reg_area.start_offset = 0;
    reg_area.address = (void *)&holding_regs[0];
    reg_area.size = sizeof(holding_regs);
    reg_area.access = MB_ACCESS_RW;
    ESP_ERROR_CHECK(mbc_slave_set_descriptor(*inst, reg_area));
    err = mbc_slave_start(*inst);
    MB_RETURN_ON_FALSE((err == ESP_OK), ESP_ERR_INVALID_STATE, TAG,
                       "mbc slave start fail, returned (0x%x).", (int)err);
    ESP_LOGI(TAG, "Modbus slave stack initialized...");
    return err;
}

mb_exception_t test_handler(void *inst, uint8_t *frame_ptr, uint16_t *len)
{
    return MB_EX_CRITICAL; // Set the exception code for slave appropriately
}

static int check_custom_handlers(void *inst)
{
    mb_fn_handler_fp handler = nullptr;
    int entry;
    uint16_t count = 0;
    esp_err_t err = ESP_FAIL;
    err = mbc_get_handler_count(inst, &count);
    MB_RETURN_ON_FALSE((err == ESP_OK), 0, TAG,
                       "mbc slave get handler count, returns(0x%x).", (int)err);
    ESP_LOGI(TAG, "Object %p, custom handler test, (registered:max) handlers: %d:%d.", inst, count, CONFIG_FMB_FUNC_HANDLERS_MAX);
    for (entry = 0x01; entry < MB_FUNC_CODE_MAX; entry++) {
        // Try to remove the handlers
        err = mbc_delete_handler(inst, (uint8_t)entry);
        if (err == ESP_OK) {
            ESP_LOGW(TAG, "Removed handler for command: (0x%x), returned (0x%x).", entry, (int)err);
        }
    }
    err = mbc_get_handler_count(inst, &count);
    MB_RETURN_ON_FALSE((err == ESP_OK && !count), 0, TAG,
                       "mbc slave get handler count, returns(0x%x), %u.", (int)err, count);

    for (entry = 0x01; entry < CONFIG_FMB_FUNC_HANDLERS_MAX; entry++) {
        err = mbc_set_handler(inst, (uint8_t)entry, test_handler);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "Could not set handler for command 0x%x, returned (0x%x).", entry, (int)err);
            break;
        }
        ESP_LOGI(TAG, "Set handler for command 0x%x, returned (0x%x).", entry, (int)err);
        err = mbc_get_handler(inst, (uint8_t)entry, &handler);
        if (err != ESP_OK || handler != test_handler) {
            ESP_LOGE(TAG, "Could not get handler for command (0x%x) = (%p), returned (0x%x).", entry, handler, (int)err);
            break;
        }
    }
    ESP_LOGI(TAG, "Last entry processed: %d.", entry);
    return entry;
}

// Intentionally verify that atomic values are layout compatible with original types
static_assert(
    sizeof(std::atomic<int>) == sizeof(int),
    "CPP atomic int types are not layout compatible with int"
);

static int check_atomic_cpp_instantiation(void)
{
    // Check atomic support: mb_uid_info_t.state is _Atomic(int) in C, std::atomic<int> in C++
    mb_uid_info_t addr_info = {};
    addr_info.index = 1;
    atomic_store(&(addr_info.state), 23);
    return atomic_load(&addr_info.state);
}

// The factory records the arguments it was called with and then fails on purpose.
static const mb_communication_info_t *s_factory_comm_info = nullptr;
static void *s_factory_parent = nullptr;
static void *s_factory_user_ctx = nullptr;

static mb_err_enum_t master_transport_factory(const mbc_master_transport_factory_args_t *args, mb_trans_base_t **transport)
{
    *transport = nullptr;
    s_factory_comm_info = args->comm_info;
    s_factory_parent = args->parent;
    s_factory_user_ctx = args->user_ctx;
    return MB_EILLSTATE;
}

static mb_err_enum_t slave_transport_factory(const mbc_slave_transport_factory_args_t *args, mb_trans_base_t **transport)
{
    *transport = nullptr;
    s_factory_comm_info = args->comm_info;
    s_factory_parent = args->parent;
    s_factory_user_ctx = args->user_ctx;
    return MB_EILLSTATE;
}

// Checks that the custom transport factory API is usable from C++.
static void check_transport_factory(void)
{
    mb_communication_info_t comm = {};
    int user_ctx = 0;
    void *ctx = nullptr;

    comm.ser_opts.mode = (mb_comm_mode_t)MB_RTU;
    comm.ser_opts.port = (uart_port_t)TEST_PORT_NUM;
    comm.ser_opts.baudrate = TEST_SPEED;
    comm.ser_opts.parity = MB_PARITY_NONE;
    comm.ser_opts.uid = 0;
    comm.ser_opts.response_tout_ms = 100;
    comm.ser_opts.data_bits = UART_DATA_8_BITS;
    comm.ser_opts.stop_bits = UART_STOP_BITS_1;

    esp_err_t err = mbc_master_create_serial_with_transport(&comm, master_transport_factory, &user_ctx, &ctx);
    MB_RETURN_ON_FALSE((err == ESP_ERR_INVALID_STATE && ctx == nullptr
                        && s_factory_comm_info == &comm && s_factory_parent != nullptr
                        && s_factory_user_ctx == &user_ctx), ;, TAG,
                       "mbc master custom transport factory check fail, returned (0x%x).", (int)err);
    ESP_LOGI(TAG, "Master custom transport factory check passed.");

    err = mbc_slave_create_serial_with_transport(&comm, slave_transport_factory, &user_ctx, &ctx);
    MB_RETURN_ON_FALSE((err == ESP_ERR_INVALID_STATE && ctx == nullptr
                        && s_factory_comm_info == &comm && s_factory_parent != nullptr
                        && s_factory_user_ctx == &user_ctx), ;, TAG,
                       "mbc slave custom transport factory check fail, returned (0x%x).", (int)err);
    ESP_LOGI(TAG, "Slave custom transport factory check passed.");
}

extern "C" void app_main(void)
{
    ESP_LOGI(TAG, "mb_port_types.h C++ atomics test passed (IDF compatible), %d, %d, %s",
             check_atomic_cpp_instantiation(), (int)ESP_IDF_VERSION, esp_get_idf_version());

    // Initialization of device peripheral and objects
    ESP_LOGI(TAG, "Setup master cpp....");
    ESP_ERROR_CHECK(master_serial_init(&pmaster_handle));
    ESP_ERROR_CHECK(mbc_master_stop(pmaster_handle));
    int last_entry = check_custom_handlers(pmaster_handle);
    MB_RETURN_ON_FALSE((last_entry >= CONFIG_FMB_FUNC_HANDLERS_MAX), ;, TAG,
                       "Incorrect number of command entries for master: %d.", (int)last_entry);
    ESP_ERROR_CHECK(mbc_master_delete(pmaster_handle));
    ESP_LOGI(TAG, "Master test passed successfully.");
    ESP_LOGI(TAG, "Setup slave cpp....");
    ESP_ERROR_CHECK(slave_serial_init(&pslave_handle));
    last_entry = check_custom_handlers(pslave_handle);
    // explicitly check stop method before delete
    ESP_ERROR_CHECK(mbc_slave_stop(pslave_handle));
    ESP_ERROR_CHECK(mbc_slave_delete(pslave_handle));
    MB_RETURN_ON_FALSE((last_entry >= CONFIG_FMB_FUNC_HANDLERS_MAX), ;, TAG,
                       "Incorrect number of command entries for slave: %d.", (int)last_entry);
    ESP_LOGI(TAG, "Slave test passed successfully.");
    check_transport_factory();
}
