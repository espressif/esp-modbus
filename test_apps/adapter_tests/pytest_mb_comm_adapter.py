# SPDX-FileCopyrightText: 2022-2023 Espressif Systems (Shanghai) CO LTD
# SPDX-License-Identifier: CC0-1.0

import pytest
from pytest_embedded import Dut


@pytest.mark.parametrize("target", ["esp32"], indirect=True)
@pytest.mark.parametrize("config", ["serial", "tcp"], indirect=True)
@pytest.mark.multi_dut_modbus_generic
def test_modbus_comm_adapter(dut: Dut) -> None:
    # Serial runs RTU, ASCII, and a second RTU case, which overruns the 60s default.
    dut.expect_unity_test_output(timeout=180)
