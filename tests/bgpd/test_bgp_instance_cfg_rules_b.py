# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_b.c adds to the program. None
# yet.
class TestBgpInstanceCfgRulesB(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"
