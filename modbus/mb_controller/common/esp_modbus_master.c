/*
 * SPDX-FileCopyrightText: 2016-2026 Espressif Systems (Shanghai) CO LTD
 *
 * SPDX-License-Identifier: Apache-2.0
 */
#include "esp_err.h"           // for esp_err_t
#include "mbc_master.h"        // for master interface define
#include "esp_modbus_master.h" // for public interface defines

// Helper macro to set custom command
#define GET_CMD(mode, access, rd_cmd, wr_cmd) (((mode == MB_PARAM_WRITE) && (access & PAR_PERMS_WRITE)) ? wr_cmd : \
                                               ((mode == MB_PARAM_READ) && (access & PAR_PERMS_READ)) ? rd_cmd : 0)

static const char TAG[] __attribute__((unused)) = "MB_CONTROLLER_MASTER";

#define API_BLOCKING_THRESHOLD 500

// This file implements public API for Modbus master controller.

/**
 * Modbus controller delete function
 */
esp_err_t mbc_master_delete(void *ctx)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE(mbm_controller->delete, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    error = mbm_controller->delete (ctx);
    MB_RETURN_ON_FALSE((error == ESP_OK), error,
                       TAG, "Master delete failure, error=(0x%x).", (uint16_t)error);
    return error;
}

/**
 * Critical section lock function
 */
esp_err_t mbc_master_lock(void *ctx)
{
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    mb_base_t *mb_obj = mbm_controller->mb_base;
    MB_RETURN_ON_FALSE((mb_obj && mb_obj->lock), ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    CRITICAL_SECTION_LOCK(mb_obj->lock);
    return ESP_OK;
}

/**
 * Critical section unlock function
 */
esp_err_t mbc_master_unlock(void *ctx)
{
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    mb_base_t *mb_obj = mbm_controller->mb_base;
    MB_RETURN_ON_FALSE((mb_obj && mb_obj->lock), ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    CRITICAL_SECTION_UNLOCK(mb_obj->lock);
    return ESP_OK;
}

esp_err_t mbc_master_get_cid_info(void *ctx, uint16_t cid, const mb_parameter_descriptor_t **param_info)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE((mbm_controller->get_cid_info && mbm_controller->is_active),
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly configured.");
    error = mbm_controller->get_cid_info(ctx, cid, param_info);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master get cid info failure, error=(0x%x).", (uint16_t)error);
    return error;
}

/**
 * Set parameter value for characteristic selected by name and cid
 */
esp_err_t mbc_master_set_parameter(void *ctx, uint16_t cid, uint8_t *value, uint8_t *type)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE((mbm_controller->set_parameter && mbm_controller->is_active),
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    error = mbm_controller->set_parameter(ctx, cid, value, type);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master set parameter failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return ESP_OK;
}

/**
 * Set parameter value for characteristic selected by name and cid
 */
esp_err_t mbc_master_set_parameter_with(void *ctx, uint16_t cid, uint8_t uid, uint8_t *value, uint8_t *type)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE((mbm_controller->set_parameter_with && mbm_controller->is_active),
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    error = mbm_controller->set_parameter_with(ctx, cid, uid, value, type);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master set parameter failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return ESP_OK;
}

/**
 * Get parameter data for corresponding characteristic
 */
esp_err_t mbc_master_get_parameter(void *ctx, uint16_t cid, uint8_t *value, uint8_t *type)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE((mbm_controller->get_parameter && mbm_controller->is_active),
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly configured.");
    error = mbm_controller->get_parameter(ctx, cid, value, type);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master get parameter failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return error;
}

/**
 * Get parameter data for corresponding characteristic
 */
esp_err_t mbc_master_get_parameter_with(void *ctx, uint16_t cid, uint8_t uid, uint8_t *value, uint8_t *type)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE((mbm_controller->get_parameter_with && mbm_controller->is_active),
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly configured.");
    error = mbm_controller->get_parameter_with(ctx, cid, uid, value, type);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master get parameter failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return error;
}

/**
 * Send custom Modbus request defined as mb_param_request_t structure
 */
esp_err_t mbc_master_send_request(void *ctx, mb_param_request_t *request, void *data_ptr)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE((mbm_controller->send_request && mbm_controller->is_active),
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly configured.");
    error = mbm_controller->send_request(ctx, request, data_ptr);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master send request failure error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return ESP_OK;
}

/**
 * Set Modbus parameter description table
 */
esp_err_t mbc_master_set_descriptor(void *ctx, const mb_parameter_descriptor_t *descriptor,
                                    const uint16_t num_elements)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");

    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE(mbm_controller->set_descriptor,
                       ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly configured.");

    error = mbm_controller->set_descriptor(ctx, descriptor, num_elements);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master set descriptor failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return ESP_OK;
}

/**
 * Modbus controller stack start function
 */
esp_err_t mbc_master_start(void *ctx)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);

    uint32_t response_tout_ms = mbm_controller->opts.comm_opts.common_opts.response_tout_ms;
    // Keep stack response timeout below API blocking threshold
    if (!response_tout_ms || (response_tout_ms >= CONFIG_FMB_MASTER_MAX_API_BLOCKING_TIME_MS)) {
        response_tout_ms = (CONFIG_FMB_MASTER_TIMEOUT_MS_RESPOND
                            <= (CONFIG_FMB_MASTER_MAX_API_BLOCKING_TIME_MS - API_BLOCKING_THRESHOLD))
                           ? CONFIG_FMB_MASTER_TIMEOUT_MS_RESPOND
                           : (CONFIG_FMB_MASTER_MAX_API_BLOCKING_TIME_MS - API_BLOCKING_THRESHOLD);
        ESP_LOGW(TAG,
                 "Master timeout option = (%u) exceeded the maximum API threshold or is uninitialized, will be set to configured value = %u.",
                 (unsigned)mbm_controller->opts.comm_opts.common_opts.response_tout_ms, (unsigned)response_tout_ms);
        mbm_controller->opts.comm_opts.common_opts.response_tout_ms = response_tout_ms;
    }

    MB_RETURN_ON_FALSE(mbm_controller->start, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    error = mbm_controller->start(ctx);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master start failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return ESP_OK;
}

/**
 * Modbus controller stack stop function
 */
esp_err_t mbc_master_stop(void *ctx)
{
    esp_err_t error = ESP_OK;
    MB_RETURN_ON_FALSE(ctx, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    mbm_controller_iface_t *mbm_controller = MB_MASTER_GET_IFACE(ctx);
    MB_RETURN_ON_FALSE(mbm_controller->stop, ESP_ERR_INVALID_STATE, TAG,
                       "Master interface is not correctly initialized.");
    error = mbm_controller->stop(ctx);
    MB_RETURN_ON_FALSE((error == ESP_OK), error, TAG,
                       "Master stop failure, error=(0x%x) (%s).",
                       (uint16_t)error, esp_err_to_name(error));
    return ESP_OK;
}

/**
 * Modbus controller helper function to check request status
 */
mb_err_enum_t mbc_master_is_request_active(void *ctx)
{
    MB_RETURN_ON_FALSE((ctx), MB_EINVAL, TAG, "incorrect instance pointer.");

    mb_master_options_t *mbm_opts = MB_MASTER_GET_OPTS(MB_MASTER_GET_IFACE_FROM_BASE(ctx));
    // is_request_active = true, request sema is taken
    bool is_request_active = (uxSemaphoreGetCount(mbm_opts->mbm_sema) == 0);
    if (!is_request_active) {
        return MB_ETIMEDOUT;
    }
    return MB_ENOERR;
}

/* ----------------------- Callback functions for Modbus stack ---------------------------------*/
// These are executed by modbus stack to read appropriate type of registers.

mb_err_enum_t mbc_reg_common_cb(mb_base_t *inst, uint8_t *data_ptr, uint16_t address, uint16_t bytes)
{
    MB_RETURN_ON_FALSE((inst && data_ptr), MB_EINVAL, TAG, "incorrect parameters provided.");

    mb_master_options_t *mbm_opts = MB_MASTER_GET_OPTS(MB_MASTER_GET_IFACE_FROM_BASE(inst));
    mb_err_enum_t ret = mbc_master_is_request_active(inst);
    if (ret != MB_ENOERR) {
        ESP_LOGE(TAG, "Late slave common response, skipping write to buffer.");
        return ret;
    }

    CRITICAL_SECTION(inst->lock) {
        uint8_t *par_buffer = mbm_opts->reg_buffer_ptr;
        uint16_t reg_len = mbm_opts->reg_buffer_size;
        if (par_buffer && !address && (bytes >= 2) && ((reg_len << 1) >= bytes)) {
            memmove(par_buffer, data_ptr, bytes);
            ret = MB_ENOERR;
        } else {
            ret = MB_ENORES;
        }
    }
    return ret;
}

/**
 * Modbus master input register callback function.
 *
 * @param inst interface context pointer
 * @param reg_buffer input register buffer
 * @param reg_addr input register address
 * @param num_regs input register number
 *
 * @return result
 */
// Callback function for reading of MB Input Registers
// mbm_reg_input_cb_serial
mb_err_enum_t mbc_reg_input_master_cb(mb_base_t *inst, uint8_t *reg_buffer, uint16_t reg_addr, uint16_t num_regs)
{
    MB_RETURN_ON_FALSE((reg_buffer && inst), MB_EINVAL, TAG,
                       "Master stack processing error.");
    mb_master_options_t *mbm_opts = MB_MASTER_GET_OPTS(MB_MASTER_GET_IFACE_FROM_BASE(inst));

    mb_err_enum_t ret = mbc_master_is_request_active(inst);
    if (ret != MB_ENOERR) {
        ESP_LOGE(TAG, "Late slave Input response, skipping write to buffer.");
        return ret;
    }

    // If input or configuration parameters are incorrect then return an error to stack layer
    CRITICAL_SECTION(inst->lock) {
        uint16_t num_input_regs = mbm_opts->reg_buffer_size;
        uint8_t *input_reg_buf = mbm_opts->reg_buffer_ptr;
        uint16_t regs_cnt = num_regs;
        if ((input_reg_buf) && (num_regs >= 1) && (num_input_regs == regs_cnt)) {
            while (regs_cnt > 0) {
                _XFER_2_RD(input_reg_buf, reg_buffer);
                regs_cnt = (uint16_t)(regs_cnt - 1);
            }
            ret = MB_ENOERR;
        } else {
            ret = MB_ENOREG;
        }
    }
    return ret;
}

/**
 * Modbus master holding register callback function.
 *
 * @param inst interface context pointer
 * @param reg_buffer holding register buffer
 * @param reg_addr holding register address
 * @param num_regs holding register number
 * @param mode read or write
 *
 * @return result
 */
// Callback function for reading of MB Holding Registers
// Executed by stack when request to read/write holding registers is received
// mbm_reg_holding_cb_serial
mb_err_enum_t mbc_reg_holding_master_cb(mb_base_t *inst, uint8_t *reg_buffer, uint16_t reg_addr,
                                        uint16_t num_regs, mb_reg_mode_enum_t mode)
{
    MB_RETURN_ON_FALSE((inst && reg_buffer), MB_EINVAL, TAG, "Master stack processing error.");
    mb_master_options_t *mbm_opts = MB_MASTER_GET_OPTS(MB_MASTER_GET_IFACE_FROM_BASE(inst));

    mb_err_enum_t ret = mbc_master_is_request_active(inst);
    if (ret != MB_ENOERR) {
        ESP_LOGE(TAG, "Late slave Holding response, skipping write to buffer.");
        return ret;
    }

    // Check input and configuration parameters for correctness
    CRITICAL_SECTION(inst->lock) {
        uint16_t num_hold_regs = mbm_opts->reg_buffer_size;
        uint8_t *holding_buf = mbm_opts->reg_buffer_ptr;
        uint16_t regs_cnt = num_regs;
        if ((holding_buf) && (num_hold_regs >= num_regs) && (num_regs >= 1)) {
            switch (mode) {
            case MB_REG_WRITE:
                while (regs_cnt > 0) {
                    _XFER_2_RD(reg_buffer, holding_buf);
                    regs_cnt = (uint16_t)(regs_cnt - 1);
                }
                break;
            case MB_REG_READ:
                while (regs_cnt > 0) {
                    _XFER_2_WR(holding_buf, reg_buffer);
                    holding_buf += 2;
                    regs_cnt = (uint16_t)(regs_cnt - 1);
                }
                break;
            }
            ret = MB_ENOERR;
        } else {
            ret = MB_ENOREG;
        }
    }
    return ret;
}

/**
 * @brief Modbus master coils read callback function.
 *
 * @param inst interface context pointer
 * @param reg_buffer coils buffer
 * @param reg_addr coils address
 * @param ncoils coils number
 * @param mode read or write
 *
 * @return result
 */
mb_err_enum_t mbc_reg_coils_master_cb(mb_base_t *inst, uint8_t *reg_buffer, uint16_t reg_addr,
                                      uint16_t ncoils, mb_reg_mode_enum_t mode)
{
    MB_RETURN_ON_FALSE((inst && reg_addr && reg_buffer), MB_EINVAL, TAG, "Master stack processing error.");
    mb_master_options_t *mbm_opts = MB_MASTER_GET_OPTS(MB_MASTER_GET_IFACE_FROM_BASE(inst));

    mb_err_enum_t ret = mbc_master_is_request_active(inst);
    if (ret != MB_ENOERR) {
        ESP_LOGE(TAG, "Late slave Coils response, skipping write to buffer");
        return ret;
    }

    reg_addr--; // The address is already + 1
    CRITICAL_SECTION(inst->lock) {
        uint16_t num_coil_regs = mbm_opts->reg_buffer_size;
        uint8_t *coils_buf = mbm_opts->reg_buffer_ptr;
        if ((num_coil_regs >= 1) && (coils_buf) && (ncoils == num_coil_regs)) {
            uint16_t reg_index = (uint16_t)(reg_addr % 8);
            uint16_t coils_cnt = ncoils;
            switch (mode) {
            case MB_REG_WRITE:
                while (coils_cnt > 0) {
                    uint8_t result = mb_util_get_bits(coils_buf, (uint16_t)(reg_index - (reg_addr % 8)), 1);
                    mb_util_set_bits(reg_buffer, (uint16_t)(reg_index - (reg_addr % 8)), 1, result);
                    reg_index = (uint16_t)(reg_index + 1);
                    coils_cnt = (uint16_t)(coils_cnt - 1);
                }
                break;
            case MB_REG_READ:
                while (coils_cnt > 0) {
                    uint8_t result = mb_util_get_bits(reg_buffer, (uint16_t)(reg_index - (reg_addr % 8)), 1);
                    mb_util_set_bits(coils_buf, (uint16_t)(reg_index - (reg_addr % 8)), 1, result);
                    reg_index = (uint16_t)(reg_index + 1);
                    coils_cnt = (uint16_t)(coils_cnt - 1);
                }
                break;
            }
            ret = MB_ENOERR;
        } else {
            // If the configuration or input parameters are incorrect then return error to stack
            ret = MB_ENOREG;
        }
    }
    return ret;
}

/**
 * Modbus master discrete callback function.
 *
 * @param inst - pointer to interface structure
 * @param reg_buffer discrete buffer
 * @param reg_addr discrete address
 * @param n_discrete discrete number
 *
 * @return result
 */
// Callback function for reading of MB Discrete Input Registers
// mbm_reg_discrete_cb_serial
mb_err_enum_t mbc_reg_discrete_master_cb(mb_base_t *inst, uint8_t *reg_buffer, uint16_t reg_addr,
        uint16_t n_discrete)
{
    MB_RETURN_ON_FALSE((inst && reg_addr && reg_buffer), MB_EINVAL, TAG, "Master stack processing error.");
    mb_master_options_t *mbm_opts = MB_MASTER_GET_OPTS(MB_MASTER_GET_IFACE_FROM_BASE(inst));

    mb_err_enum_t ret = mbc_master_is_request_active(inst);
    if (ret != MB_ENOERR) {
        ESP_LOGE(TAG, "Late slave Discrete response, skipping write to buffer.");
        return ret;
    }

    // It is already plus one in Modbus function method.
    reg_addr--;
    CRITICAL_SECTION(inst->lock) {
        uint16_t num_discr_regs = mbm_opts->reg_buffer_size;
        uint8_t *discr_buf = mbm_opts->reg_buffer_ptr;
        if ((num_discr_regs >= 1) && (discr_buf) && (n_discrete >= 1) && (n_discrete == num_discr_regs)) {
            uint16_t bit_index = (uint16_t)(reg_addr % 8); // Get bit index
            uint16_t num_reg = n_discrete;
            uint8_t *temp_discr_buf = discr_buf;
            while (num_reg > 0) {
                uint8_t result = mb_util_get_bits(reg_buffer, (uint16_t)(bit_index - (reg_addr % 8)), 1);
                mb_util_set_bits(temp_discr_buf, (uint16_t)(bit_index - (reg_addr % 8)), 1, result);
                bit_index = (uint16_t)(bit_index + 1);
                num_reg = (uint16_t)(num_reg - 1);
            }
            ret = MB_ENOERR;
        } else {
            ret = MB_ENOREG;
        }
    }
    return ret;
}

// Helper function to set parameter buffer according to its type
esp_err_t mbc_master_set_param_data(void *dest, void *src, mb_descr_type_t param_type, size_t param_size)
{
    esp_err_t err = ESP_OK;
    MB_RETURN_ON_FALSE((src), ESP_ERR_INVALID_STATE, TAG, "incorrect data pointer.");
    MB_RETURN_ON_FALSE((dest), ESP_ERR_INVALID_STATE, TAG, "incorrect data pointer.");
    void *dest_ptr = dest;
    void *src_ptr = src;

    // Transfer parameter data into value of characteristic
    switch (param_type) {
    case PARAM_TYPE_U8:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U8) {
            *((uint8_t *)dest_ptr) = *((uint8_t *)src_ptr);
        }
        break;

    case PARAM_TYPE_U16:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U16) {
            *((uint16_t *)dest_ptr) = *((uint16_t *)src_ptr);
        }
        break;

    case PARAM_TYPE_U32:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U32) {
            *((uint32_t *)dest_ptr) = *((uint32_t *)src_ptr);
        }
        break;

    case PARAM_TYPE_FLOAT:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_FLOAT) {
            *((float *)dest_ptr) = *(float *)src_ptr;
        }
        break;

    case PARAM_TYPE_ASCII:
    case PARAM_TYPE_BIN:
        memcpy(dest, src, param_size);
        break;

#if CONFIG_FMB_EXT_TYPE_SUPPORT

    case PARAM_TYPE_I8_A:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U8_REG) {
            mb_set_int8_a((val_16_arr *)dest_ptr, (*(int8_t *)src_ptr));
            ESP_LOGV(TAG, "Convert uint8 B[%d] 0x%04" PRIx16 " = 0x%04" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I8_B:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U8_REG) {
            mb_set_int8_b((val_16_arr *)dest_ptr, (int8_t)((*(uint16_t *)src_ptr) >> 8));
            ESP_LOGV(TAG, "Convert int8 A[%d] 0x%02" PRIx16 " = 0x%02" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U8_A:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U8_REG) {
            mb_set_uint8_a((val_16_arr *)dest_ptr, (*(uint8_t *)src_ptr));
            ESP_LOGV(TAG, "Convert uint8 A[%d] 0x%02" PRIx16 " = %02" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U8_B:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U8_REG) {
            uint8_t data = (uint8_t)((*(uint16_t *)src_ptr) >> 8);
            mb_set_uint8_b((val_16_arr *)dest_ptr, data);
            ESP_LOGV(TAG, "Convert uint8 B[%d] 0x%02" PRIx16 " = 0x%02" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I16_AB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I16) {
            mb_set_int16_ab((val_16_arr *)dest_ptr, *(int16_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int16 AB[%d] 0x%04" PRIx16 " = 0x%04" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I16_BA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I16) {
            mb_set_int16_ba((val_16_arr *)dest_ptr, *(int16_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int16 BA[%d] 0x%04" PRIx16 " = 0x%04" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U16_AB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U16) {
            mb_set_uint16_ab((val_16_arr *)dest_ptr, *(uint16_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint16 AB[%d] 0x%02" PRIx16 " = 0x%02" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U16_BA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U16) {
            mb_set_uint16_ba((val_16_arr *)dest_ptr, *(uint16_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint16 BA[%d] 0x%02" PRIx16 " = 0x%02" PRIx16, i, *(uint16_t *)src_ptr, *(uint16_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I32_ABCD:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I32) {
            mb_set_int32_abcd((val_32_arr *)dest_ptr, *(int32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int32 ABCD[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U32_ABCD:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U32) {
            mb_set_uint32_abcd((val_32_arr *)dest_ptr, *(uint32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint32 ABCD[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_FLOAT_ABCD:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_FLOAT) {
            mb_set_float_abcd((val_32_arr *)dest_ptr, *(float *)src_ptr);
            ESP_LOGV(TAG, "Convert float ABCD[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I32_CDAB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I32) {
            mb_set_int32_cdab((val_32_arr *)dest_ptr, *(int32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int32 CDAB[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U32_CDAB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U32) {
            mb_set_uint32_cdab((val_32_arr *)dest_ptr, *(uint32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint32 CDAB[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_FLOAT_CDAB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_FLOAT) {
            mb_set_float_cdab((val_32_arr *)dest_ptr, *(float *)src_ptr);
            ESP_LOGV(TAG, "Convert float CDAB[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I32_BADC:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I32) {
            mb_set_int32_badc((val_32_arr *)dest_ptr, *(int32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int32 BADC[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U32_BADC:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U32) {
            mb_set_uint32_badc((val_32_arr *)dest_ptr, *(uint32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint32 BADC[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_FLOAT_BADC:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_FLOAT) {
            mb_set_float_badc((val_32_arr *)dest_ptr, *(float *)src_ptr);
            ESP_LOGV(TAG, "Convert float BADC[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I32_DCBA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I32) {
            mb_set_int32_dcba((val_32_arr *)dest_ptr, *(int32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int32 DCBA[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U32_DCBA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U32) {
            mb_set_uint32_dcba((val_32_arr *)dest_ptr, *(uint32_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint32 DCBA[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_FLOAT_DCBA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_FLOAT) {
            mb_set_float_dcba((val_32_arr *)dest_ptr, *(float *)src_ptr);
            ESP_LOGV(TAG, "Convert float DCBA[%d] 0x%04" PRIx32 " = 0x%04" PRIx32, i, *(uint32_t *)src_ptr, *(uint32_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I64_ABCDEFGH:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I64) {
            mb_set_int64_abcdefgh((val_64_arr *)dest_ptr, *(int64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int64 ABCDEFGH[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U64_ABCDEFGH:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U64) {
            mb_set_uint64_abcdefgh((val_64_arr *)dest_ptr, *(uint64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert double ABCDEFGH[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_DOUBLE_ABCDEFGH:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_DOUBLE) {
            mb_set_double_abcdefgh((val_64_arr *)dest_ptr, *(double *)src_ptr);
            ESP_LOGV(TAG, "Convert double ABCDEFGH[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I64_HGFEDCBA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I64) {
            mb_set_int64_hgfedcba((val_64_arr *)dest_ptr, *(int64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int64 HGFEDCBA[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U64_HGFEDCBA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U64) {
            mb_set_uint64_hgfedcba((val_64_arr *)dest_ptr, *(uint64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert double HGFEDCBA[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_DOUBLE_HGFEDCBA:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_DOUBLE) {
            mb_set_double_hgfedcba((val_64_arr *)dest_ptr, *(double *)src_ptr);
            ESP_LOGV(TAG, "Convert double HGFEDCBA[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I64_GHEFCDAB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I64) {
            mb_set_int64_ghefcdab((val_64_arr *)dest_ptr, *(int64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int64 GHEFCDAB[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U64_GHEFCDAB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U64) {
            mb_set_uint64_ghefcdab((val_64_arr *)dest_ptr, *(uint64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint64 GHEFCDAB[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_DOUBLE_GHEFCDAB:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_DOUBLE) {
            mb_set_double_ghefcdab((val_64_arr *)dest_ptr, *(double *)src_ptr);
            ESP_LOGV(TAG, "Convert double GHEFCDAB[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_I64_BADCFEHG:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_I64) {
            mb_set_int64_badcfehg((val_64_arr *)dest_ptr, *(int64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert int64 BADCFEHG[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_U64_BADCFEHG:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_U64) {
            mb_set_uint64_badcfehg((val_64_arr *)dest_ptr, *(uint64_t *)src_ptr);
            ESP_LOGV(TAG, "Convert uint64 BADCFEHG[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

    case PARAM_TYPE_DOUBLE_BADCFEHG:
        for MB_EACH_ELEM(src_ptr, dest_ptr, param_size, PARAM_SIZE_DOUBLE) {
            mb_set_double_badcfehg((val_64_arr *)dest_ptr, *(double *)src_ptr);
            ESP_LOGV(TAG, "Convert double BADCFEHG[%d] 0x%" PRIx64 " = 0x%" PRIx64, i, *(uint64_t *)src_ptr, *(uint64_t *)dest_ptr);
        }
        break;

#endif
    default:
        ESP_LOGE(TAG, "%s: Incorrect param type (%u).",
                 __FUNCTION__, (unsigned)param_type);
        err = ESP_ERR_NOT_SUPPORTED;
        break;
    }
    return err;
}

// Helper function to get configured Modbus command for each type of Modbus register area.
// Supports custom command options using the PAR_PERMS_CUST_CMD permission.
// The MB_PARAM_CUSTOM register type mimics the custom commands specifically handled with
// custom command handlers which have to be defined in command handling table.
uint8_t mbc_master_get_command(const mb_parameter_descriptor_t *descr, mb_param_mode_t mode)
{
    MB_RETURN_ON_FALSE((descr), 0, TAG, "incorrect data pointer.");
    uint8_t command = 0;
    switch (descr->mb_param_type) {
    case MB_PARAM_HOLDING:
        command = GET_CMD(mode, descr->access, MB_FUNC_READ_HOLDING_REGISTER, MB_FUNC_WRITE_MULTIPLE_REGISTERS);
        break;
    case MB_PARAM_INPUT:
        command = GET_CMD(mode, descr->access, MB_FUNC_READ_INPUT_REGISTER, 0);
        break;
    case MB_PARAM_COIL:
        command = GET_CMD(mode, descr->access, MB_FUNC_READ_COILS, MB_FUNC_WRITE_MULTIPLE_COILS);
        break;
    case MB_PARAM_DISCRETE:
        command = GET_CMD(mode, descr->access, MB_FUNC_READ_DISCRETE_INPUTS, 0);
        break;
    case MB_PARAM_CUSTOM:
        if (descr->access & PAR_PERMS_CUST_CMD) {
            // Use custom command in the request for read or write
            command = GET_CMD(mode, descr->access, (uint8_t)descr->param_opts.cust_cmd_read, (uint8_t)descr->param_opts.cust_cmd_write);
        } else {
            command = 0;
        }
        break;
    default:
        ESP_LOGE(TAG, "%s: Incorrect param type (%u)", __FUNCTION__, (unsigned)descr->mb_param_type);
        break;
    }
    return command;
}
