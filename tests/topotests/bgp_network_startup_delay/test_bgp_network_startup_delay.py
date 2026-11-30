#!/usr/bin/env python
# SPDX-License-Identifier: ISC
#
# test_bgp_network_startup_delay.py
#
# Copyright (c) 2026 by Nick Bouliane
#

"""
Test the startup delay of a network, "network ... startup-delay (1-3600)".

r2 announces networks to r1: in IPv4 unicast, in IPv6 unicast and, from a
VRF, as EVPN type-5 routes. Some of them have a startup delay, they are not
originated before bgpd of r2 has been running for that long:

- a network with a delay is not announced during its delay, a network
  without one is announced at once
- every network is announced at the end of its own delay
- after the delay a network is originated at once, also a new one
- the delay applies again after a restart of bgpd
- during the delay, the delay of a network can be set, changed and removed
"""

import os
import re
import sys
import pytest
import platform

pytestmark = [pytest.mark.bgpd, pytest.mark.evpn]

CWD = os.path.dirname(os.path.realpath(__file__))
sys.path.append(os.path.join(CWD, "../"))

# pylint: disable=C0413
from lib import topotest
from lib.topogen import Topogen, get_topogen
from lib.topolog import logger
from lib.common_config import kill_router_daemons, start_router_daemons, step

VRF = 101

# What r1 receives at once, and what it receives after a delay. The routes of
# the VRF are EVPN type-5 routes on r1.
PLAIN = {"10.0.0.1/32", "fd00::1/128", "evpn 10.0.101.1"}
DELAY_45 = {"10.0.0.2/32", "fd00::2/128", "evpn 10.0.101.2"}
DELAY_70 = {"fd00::3/128"}

# The same networks, as r2 names them
WAIT_45 = {"10.0.0.2/32", "fd00::2/128", "10.0.101.2/32"}
WAIT_70 = {"fd00::3/128"}


def build_topo(tgen):
    sw = tgen.add_switch("s1")
    for r in ("r1", "r2"):
        tgen.add_router(r)
        sw.add_link(tgen.gears[r], nodeif="eth-{}".format(r))


def _setup_vrf(router, vrf):
    """
    Setup the linux network namespace of a VRF, with what a L3VNI needs.
    Router names should be r<num> for proper indexing.
    """
    ns = f"vrf-{vrf}"
    idx = router.name[1:]
    ip = f"192.168.2.{idx}"
    mac = f"52:54:00:00:{idx}{idx}:{idx}{idx}"
    iface = f"eth-{router.name}"

    router.add_netns(ns)
    router.cmd_raises(
        f"""
ip link add loop{vrf} type dummy
ip link add vxlan-{vrf} type vxlan id {vrf} dstport 4789 dev {iface} local {ip}
"""
    )
    router.set_intf_netns(f"loop{vrf}", ns, up=True)
    router.set_intf_netns(f"vxlan-{vrf}", ns, up=True)
    router.cmd_raises(
        f"""
ip -n vrf-{vrf} link set lo up
ip -n vrf-{vrf} link add bridge-{vrf} address {mac} type bridge stp_state 0
ip -n vrf-{vrf} link set dev vxlan-{vrf} master bridge-{vrf}
ip -n vrf-{vrf} link set bridge-{vrf} up
ip -n vrf-{vrf} link set vxlan-{vrf} up
"""
    )


def setup_module(mod):
    tgen = Topogen(build_topo, mod.__name__)
    tgen.start_topology()

    kernelv = platform.release()
    if topotest.version_cmp(kernelv, "4.18") < 0:
        logger.info(
            "For EVPN, kernel version should be minimum 4.18. Kernel present {}".format(
                kernelv
            )
        )
        return pytest.skip("Skipping startup delay test. Kernel not supported")

    _setup_vrf(tgen.net["r2"], VRF)

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        router.use_netns_vrf()
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()
    tgen.gears["r2"].net.delete_netns("vrf-{}".format(VRF))
    tgen.stop_topology()


def _routes(router, afi, vrf=None):
    "The prefixes of a BGP table"
    cmd = "show bgp {}{} unicast json".format(
        "vrf {} ".format(vrf) if vrf else "", afi
    )
    return set(router.vtysh_cmd(cmd, isjson=True).get("routes", {}).keys())


def _seen():
    "What r1 has received from r2"
    r1 = get_topogen().gears["r1"]

    output = r1.vtysh_cmd("show bgp l2vpn evpn route type prefix")
    type5 = re.findall(r"\[5\]:\[0\]:\[\d+\]:\[([0-9a-f.:]+)\]", output)

    return _routes(r1, "ipv4") | _routes(r1, "ipv6") | {"evpn " + x for x in type5}


def _waiting():
    "The networks of r2 that wait for the end of their startup delay"
    r2 = get_topogen().gears["r2"]
    output = r2.vtysh_cmd("show bgp network startup-delay json", isjson=True)
    waiting = set()

    for families in output.values():
        for networks in families.values():
            for network, data in networks.items():
                assert data["remainingSeconds"] <= data["startupDelay"]
                if data["waiting"]:
                    waiting.add(network)
                else:
                    assert data["remainingSeconds"] == 0

    return waiting


def _expect(func, msg, count=60, wait=1):
    "Wait for func() to return None"
    _, result = topotest.run_and_expect(func, None, count=count, wait=wait)
    assert result is None, "{}: {}".format(msg, result)


def _expect_seen(present, msg, absent=frozenset(), count=60):
    def _check():
        seen = _seen()
        if present <= seen and not absent & seen:
            return None
        return "r1 has {}".format(sorted(seen))

    _expect(_check, msg, count=count)


def _check_held(held, waiting):
    """
    The networks that wait are not on r1. What r1 has is read first: a
    network that still waits after that was not announced before.
    """
    seen = _seen()
    assert _waiting() == waiting, "the networks that wait are not the expected ones"
    assert not held & seen, "r1 has a network that waits for its startup delay"


def _configure(lines, vrf=None, afi="ipv4"):
    r2 = get_topogen().gears["r2"]
    r2.vtysh_cmd(
        "configure terminal\nrouter bgp 65000{}\naddress-family {} unicast\n{}\n".format(
            " vrf {}".format(vrf) if vrf else "", afi, "\n".join(lines)
        )
    )


def test_startup_delay_held():
    "During their delay the networks are not originated, the others are"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("r1 receives the networks that have no startup delay")
    _expect_seen(PLAIN, "r1 did not receive the networks without a delay")

    step("the networks with a startup delay wait, r1 does not have them")
    _check_held(DELAY_45 | DELAY_70, WAIT_45 | WAIT_70)

    step("they are not in the BGP tables of r2 either")
    assert "10.0.0.1/32" in _routes(r2, "ipv4")
    assert "10.0.0.2/32" not in _routes(r2, "ipv4")
    assert not {"fd00::2/128", "fd00::3/128"} & _routes(r2, "ipv6")
    assert "10.0.101.1/32" in _routes(r2, "ipv4", vrf="vrf-101")
    assert "10.0.101.2/32" not in _routes(r2, "ipv4", vrf="vrf-101")

    step("the delay is in the running configuration and in the show command")
    output = r2.vtysh_cmd("show running-config")
    for line in (
        "  network 10.0.0.1/32\n",
        "  network 10.0.0.2/32 startup-delay 45\n",
        "  network fd00::2/128 startup-delay 45\n",
        "  network fd00::3/128 startup-delay 70\n",
        "  network 10.0.101.2/32 startup-delay 45\n",
    ):
        assert line in output, "{} is not in the running configuration".format(line)

    output = r2.vtysh_cmd("show bgp network startup-delay")
    assert "BGP instance VRF vrf-101, IPv4 Unicast\n" in output
    assert re.search(
        r"  10.0.101.2/32 startup-delay 45, waiting, \d+ seconds left\n", output
    ), output
    assert "10.0.0.1/32" not in output


def test_startup_delay_first():
    "The networks are originated at the end of their own delay"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("r1 receives the networks with the delay of 45 seconds")
    _expect_seen(DELAY_45, "r1 did not receive the networks after their delay")

    step("the network with the delay of 70 seconds still waits")
    _check_held(DELAY_70, WAIT_70)


def test_startup_delay_second():
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    step("r1 receives the network with the delay of 70 seconds")
    _expect_seen(DELAY_70, "r1 did not receive the network after its delay")
    assert _waiting() == set()
    assert PLAIN | DELAY_45 | DELAY_70 <= _seen()

    output = tgen.gears["r2"].vtysh_cmd("show bgp network startup-delay")
    assert "  fd00::3/128 startup-delay 70, not waiting\n" in output, output


def test_startup_delay_is_over():
    "After the delay a network is originated at once"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("a new network with a startup delay is originated at once")
    _configure(["network 10.0.0.4/32 startup-delay 45"])
    _expect_seen({"10.0.0.4/32"}, "the new network was not announced", count=10)
    assert _waiting() == set()
    assert "  network 10.0.0.4/32 startup-delay 45\n" in r2.vtysh_cmd(
        "show running-config"
    )

    step("a delay set on a network that is announced changes nothing")
    _configure(["network 10.0.0.1/32 startup-delay 45"])
    assert _waiting() == set()
    assert "10.0.0.1/32" in _routes(r2, "ipv4")
    assert "  network 10.0.0.1/32 startup-delay 45\n" in r2.vtysh_cmd(
        "show running-config"
    )

    step("the delay of a network is removed, and a network with a delay too")
    _configure(["network 10.0.0.1/32", "no network 10.0.0.4/32 startup-delay 45"])
    output = r2.vtysh_cmd("show running-config")
    assert "  network 10.0.0.1/32\n" in output
    assert "10.0.0.4/32" not in output
    _expect_seen(PLAIN, "10.0.0.4/32 was not withdrawn", absent={"10.0.0.4/32"}, count=10)


def test_startup_delay_bgpd_restart():
    "The delay applies again when bgpd restarts"
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r2 = tgen.gears["r2"]

    step("restart bgpd of r2, with the configuration loaded as at boot")
    kill_router_daemons(tgen, "r2", ["bgpd"], save_config=False)
    _expect_seen(set(), "r1 kept routes of r2", absent=PLAIN | DELAY_45 | DELAY_70)
    start_router_daemons(tgen, "r2", ["bgpd"])
    r2.cmd("vtysh -f {}".format(os.path.join(CWD, "r2/frr.conf")))

    step("the networks with a startup delay wait again")
    _expect_seen(PLAIN, "r1 did not receive the networks without a delay")
    _check_held(DELAY_45 | DELAY_70, WAIT_45 | WAIT_70)

    step("a delay removed during the delay: the network is originated at once")
    _configure(["network fd00::2/128"], afi="ipv6")
    _expect_seen({"fd00::2/128"}, "fd00::2/128 was not announced", count=10)

    step("a delay set during the delay: the network is withdrawn and waits")
    _configure(["network 10.0.0.1/32 startup-delay 45"])
    _expect_seen(set(), "10.0.0.1/32 was not withdrawn", absent={"10.0.0.1/32"}, count=10)

    step("a new network with a delay that is over already is originated at once")
    _configure(["network 10.0.0.5/32 startup-delay 1"])
    _expect_seen({"10.0.0.5/32"}, "10.0.0.5/32 was not announced", count=10)

    step("a network removed during its delay is never originated")
    _configure(["no network fd00::3/128 startup-delay 70"], afi="ipv6")

    _check_held(
        {"10.0.0.1/32", "10.0.0.2/32", "evpn 10.0.101.2"},
        {"10.0.0.1/32", "10.0.0.2/32", "10.0.101.2/32"},
    )

    step("at the end of the delay the networks that waited are originated")
    _expect_seen(
        PLAIN | DELAY_45 | {"10.0.0.5/32"},
        "r1 did not receive the networks after their delay",
        absent=DELAY_70,
    )
    assert _waiting() == set()
    assert tgen.gears["r2"].check_router_running() == ""


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
