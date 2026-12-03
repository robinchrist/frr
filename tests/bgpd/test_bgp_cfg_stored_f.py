# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_cfg_stored_f.c adds to the program, in the order
# the program prints them.
class TestBgpCfgStoredF(frrtest.TestMultiOut):
    program = "./test_bgp_cfg_stored"


TestBgpCfgStoredF.okfail("local MAC set, the call succeeds")
TestBgpCfgStoredF.okfail("local MAC set, the call fails")
TestBgpCfgStoredF.okfail("local MAC removal, the call succeeds")
TestBgpCfgStoredF.okfail("local MAC removal, the call fails")
TestBgpCfgStoredF.okfail(
    "community alias set, a pair, the pair again, another alias for it"
)
TestBgpCfgStoredF.okfail(
    "community alias set, an alias left behind is deleted before the warning"
)
TestBgpCfgStoredF.okfail(
    "community alias set, nothing left behind and the same warning"
)
