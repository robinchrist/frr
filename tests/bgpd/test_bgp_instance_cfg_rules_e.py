# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_e.c adds to the program.
class TestBgpInstanceCfgRulesE(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


for holdtime in [0, 1, 2, 3, 4, 65535]:
    TestBgpInstanceCfgRulesE.okfail("timers rule: a holdtime of %d" % holdtime)
