# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Robin Christ for partimus GmbH
#
import frrtest


# The cases that test_bgp_instance_cli_d.c adds to the program. None yet.
class TestBgpInstanceCliD(frrtest.TestMultiOut):
    program = "./test_bgp_instance_cli"
