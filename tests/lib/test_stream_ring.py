# SPDX-License-Identifier: GPL-2.0-or-later
import frrtest


class TestStreamRing(frrtest.TestMultiOut):
    program = "./test_stream_ring"


TestStreamRing.exit_cleanly()
