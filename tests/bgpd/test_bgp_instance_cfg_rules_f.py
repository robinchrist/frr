# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cfg_rules_f.c adds to the program, in
# the order the program prints them.
class TestBgpInstanceCfgRulesF(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cfg_rules"


MESSAGES = [0, 1, 255, 256, 300]

for length in MESSAGES:
    TestBgpInstanceCfgRulesF.okfail("shutdown message rule: %d bytes" % length)
TestBgpInstanceCfgRulesF.okfail("shutdown message check: no message")
for length in MESSAGES:
    TestBgpInstanceCfgRulesF.okfail("shutdown message check: %d bytes" % length)

TestBgpInstanceCfgRulesF.okfail("default instance rule: one to use")
TestBgpInstanceCfgRulesF.okfail("default instance rule: none to use")
TestBgpInstanceCfgRulesF.okfail("local MAC check: a default instance")
TestBgpInstanceCfgRulesF.okfail("local MAC check: a hidden default instance")
TestBgpInstanceCfgRulesF.okfail("local MAC check: no default instance")

TestBgpInstanceCfgRulesF.okfail("community alias rule: a community")
TestBgpInstanceCfgRulesF.okfail("community alias rule: a large community")
TestBgpInstanceCfgRulesF.okfail("community alias rule: both")
TestBgpInstanceCfgRulesF.okfail("community alias rule: neither")
TestBgpInstanceCfgRulesF.okfail("community alias check: 65000:1")
TestBgpInstanceCfgRulesF.okfail("community alias check: 65000:1:1")
TestBgpInstanceCfgRulesF.okfail("community alias check: no-export")
TestBgpInstanceCfgRulesF.okfail("community alias check: foo")
TestBgpInstanceCfgRulesF.okfail("community alias check: 65000:1:1:1")

TestBgpInstanceCfgRulesF.okfail("interface BGP data rule: it has its data")
TestBgpInstanceCfgRulesF.okfail("interface BGP data rule: it has none")
TestBgpInstanceCfgRulesF.okfail("interface BGP data rule: it has none, another name")
TestBgpInstanceCfgRulesF.okfail("interface BGP data check: it has its data")
TestBgpInstanceCfgRulesF.okfail("interface BGP data check: it has none")
