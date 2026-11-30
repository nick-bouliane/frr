#!/usr/bin/env python
# SPDX-License-Identifier: ISC

# Copyright (c) 2026 Nick Bouliane

"""
Test the RT tracker by route target: `show rt-tracker rt <RT>`.

Topology, on one LAN:

    r2 ---- r1 ---- r3

r2 and r3 advertise EVPN type-5 routes to r1, which tracks the route targets
that each of them announces:

  r2 (192.168.2.2)
    vrf-101: RT 65000:101                      2 routes (IPv4, IPv6)
    vrf-102: RT 65002:102                      1 route
    vrf-104: RT 65000:104                      1 route, RD 65000:104
  r3 (192.168.2.3)
    vrf-101: RT 65000:101                      2 routes (IPv4, IPv6)
    vrf-102: RT 4200000003:102                 1 route
    vrf-103: RT 65003:103 and 192.168.0.3:103  1 route
    vrf-104: RT 65003:104                      1 route, RD 65000:104

So that there is a route target that both announce, a number after the colon
that they announce with something else before it, a route with two route
targets, and each of the three encodings of a route target: an AS number of
two bytes, an AS number of four bytes, an IPv4 address. And the route of
vrf-104 is the same one from both, the same RD and the same prefix: r1 has two
paths for it and one of them only is the best path.

Tests verify, on r1:
  1. the peers that a route target is tracked with, and with a wildcard for
     what is before the colon, the route targets and the peers of each
  2. the count of routes of each peer for a route target
  3. that a peer is tracked with the route targets of a route that is not the
     best path
  4. that a peer leaves a route target with the last of its routes that has it
  5. that a peer that goes down leaves all of its route targets, and gets them
     again when it is back
  6. that a route that is sent again with other route targets, without being
     withdrawn, is tracked with the ones that it has
  7. that a route target is still found when its routes are withdrawn after
     the threshold between the general and the VPC route targets was changed
  8. that a malformed route target is refused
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

R2 = "192.168.2.2"
R3 = "192.168.2.3"

# The VRFs of each router that advertises routes
VRFS = {"r2": (101, 102, 104), "r3": (101, 102, 103, 104)}


def build_topo(tgen):
    sw = tgen.add_switch("s1")
    for r in ("r1", "r2", "r3"):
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
    router.cmd_raises(f"""
ip link add loop{vrf} type dummy
ip link add vxlan-{vrf} type vxlan id {vrf} dstport 4789 dev {iface} local {ip}
""")
    router.set_intf_netns(f"loop{vrf}", ns, up=True)
    router.set_intf_netns(f"vxlan-{vrf}", ns, up=True)
    router.cmd_raises(f"""
ip -n vrf-{vrf} link set lo up
ip -n vrf-{vrf} link add bridge-{vrf} address {mac} type bridge stp_state 0
ip -n vrf-{vrf} link set dev vxlan-{vrf} master bridge-{vrf}
ip -n vrf-{vrf} link set bridge-{vrf} up
ip -n vrf-{vrf} link set vxlan-{vrf} up
""")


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
        return pytest.skip("Skipping RT tracker test. Kernel not supported")

    for rname, vrfs in VRFS.items():
        for vrf in vrfs:
            _setup_vrf(tgen.net[rname], vrf)

    for rname, router in tgen.routers().items():
        logger.info("Loading router %s" % rname)
        router.use_netns_vrf()
        router.load_frr_config(os.path.join(CWD, "{}/frr.conf".format(rname)))

    tgen.start_router()


def teardown_module(_mod):
    tgen = get_topogen()

    for rname, vrfs in VRFS.items():
        for vrf in vrfs:
            tgen.gears[rname].net.delete_netns("vrf-{}".format(vrf))
    tgen.stop_topology()


def _rt_peers(router, rt, detail=False):
    """
    What `show rt-tracker rt <rt>` displays: the list of (route target, peers)
    in the order that they are displayed, where peers is the list of the
    addresses of the peers, or of (address, count of routes) with detail.

    None if the output is not as expected.
    """
    output = router.vtysh_cmd(
        "show rt-tracker rt {}{}".format(rt, " detail" if detail else "")
    )
    lines = output.splitlines()

    if lines and lines[0] == "No peer is tracked with route target {}".format(rt):
        return [] if len(lines) == 1 else None

    result = []
    counts = []
    total = None
    for line in lines:
        m = re.match(r"Route target (\S+), peers: (\d+)$", line)
        if m:
            result.append((m.group(1), []))
            counts.append(int(m.group(2)))
            continue

        m = re.match(r"  (\S+)(?: \(\S+\))?(?:, routes: (\d+))?$", line)
        if m and result:
            if detail != (m.group(2) is not None):
                return None
            peer = (m.group(1), int(m.group(2))) if detail else m.group(1)
            result[-1][1].append(peer)
            continue

        m = re.match(r"Total: (\d+) route targets$", line)
        if m and total is None:
            total = int(m.group(1))
            continue

        return None

    # The counts that are displayed are the ones of what is
    if counts != [len(peers) for _, peers in result]:
        return None
    if total != (len(result) if rt.startswith("*") else None):
        return None

    return result


def _expect(router, expected, detail=False):
    """
    Wait for `show rt-tracker rt` to display what is expected, which is a
    dict of what _rt_peers() is to return for each route target.
    """

    def _check():
        for rt, peers in expected.items():
            got = _rt_peers(router, rt, detail)
            if got != peers:
                return "rt {}: {}, expected {}".format(rt, got, peers)
        return None

    _, result = topotest.run_and_expect(_check, None, count=60, wait=1)
    assert result is None, result


def _configure(router, lines):
    router.vtysh_cmd("\n".join(["configure terminal"] + lines + ["end"]))


def test_rt_tracker_rt():
    """
    The peers that are tracked with a route target, and with a wildcard, the
    route targets that have the number after the colon and the peers of each.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _expect(
        r1,
        {
            # Both announce it, and the peers are sorted by address
            "65000:101": [("65000:101", [R2, R3])],
            "*:101": [("65000:101", [R2, R3])],
            # Each has its own for 102, one with an AS number of two bytes
            # and one with an AS number of four bytes
            "65002:102": [("65002:102", [R2])],
            "4200000003:102": [("4200000003:102", [R3])],
            "*:102": [("65002:102", [R2]), ("4200000003:102", [R3])],
            # A route with two route targets, one with an IPv4 address
            "65003:103": [("65003:103", [R3])],
            "192.168.0.3:103": [("192.168.0.3:103", [R3])],
            "*:103": [("65003:103", [R3]), ("192.168.0.3:103", [R3])],
            # Not what is before the colon, and not a wildcard
            "65001:101": [],
            "0:101": [],
            "192.168.0.2:103": [],
            # Nobody has this number, and 10 is not 101
            "*:199": [],
            "*:10": [],
        },
    )


def test_rt_tracker_rt_not_best():
    """
    A peer is tracked with the route targets of each route that it announces,
    not only of the ones that are the best path: r2 and r3 announce the same
    route, each with a route target of its own, and one only is selected.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    def _check_paths():
        output = r1.vtysh_cmd("show bgp l2vpn evpn rt *:104 json", isjson=True)
        route = output.get("65000:104", {}).get("[5]:[0]:[32]:[10.0.104.1]", {})
        paths = route.get("paths", [])
        best = [path for path in paths if path.get("bestpath")]
        if len(paths) != 2 or len(best) != 1:
            return "{} paths, {} best: {}".format(len(paths), len(best), output)
        return None

    _, result = topotest.run_and_expect(_check_paths, None, count=60, wait=1)
    assert result is None, result

    _expect(
        r1,
        {
            "65000:104": [("65000:104", [(R2, 1)])],
            "65003:104": [("65003:104", [(R3, 1)])],
            "*:104": [("65000:104", [(R2, 1)]), ("65003:104", [(R3, 1)])],
        },
        detail=True,
    )


def test_rt_tracker_rt_detail():
    """
    The count of routes of each peer for a route target, and the route
    targets of a peer the other way around.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _expect(
        r1,
        {
            "65000:101": [("65000:101", [(R2, 2), (R3, 2)])],
            "*:102": [("65002:102", [(R2, 1)]), ("4200000003:102", [(R3, 1)])],
            "*:103": [("65003:103", [(R3, 1)]), ("192.168.0.3:103", [(R3, 1)])],
        },
        detail=True,
    )

    # By peer, a route target that has an IPv4 address is displayed as one
    output = r1.vtysh_cmd("show rt-tracker peer {} detail".format(R3))
    for rt in (
        "65000:101(2 routes)",
        "4200000003:102(1 routes)",
        "65003:103(1 routes)",
        "192.168.0.3:103(1 routes)",
    ):
        assert " {}".format(rt) in output, output

    output = r1.vtysh_cmd("show rt-tracker peer {}".format(R2))
    assert "65000:101 65002:102" in output, output


def test_rt_tracker_rt_withdraw():
    """
    A peer is tracked with a route target as long as it has a route with it.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    _configure(
        r3,
        [
            "router bgp 65000 vrf vrf-101",
            "address-family ipv4 unicast",
            "no network 10.0.101.3/32",
        ],
    )
    _expect(r1, {"65000:101": [("65000:101", [(R2, 2), (R3, 1)])]}, detail=True)

    _configure(
        r3,
        [
            "router bgp 65000 vrf vrf-101",
            "address-family ipv6 unicast",
            "no network fd01::3/128",
        ],
    )
    _expect(
        r1,
        {
            "65000:101": [("65000:101", [R2])],
            "*:101": [("65000:101", [R2])],
            # The others are as they were
            "*:102": [("65002:102", [R2]), ("4200000003:102", [R3])],
            "*:103": [("65003:103", [R3]), ("192.168.0.3:103", [R3])],
        },
    )


def test_rt_tracker_rt_peer_down():
    """
    A peer that goes down is no longer tracked with any route target, and a
    route target that no peer is tracked with is no longer known. When the
    peer is back, it is tracked with what it announces then.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    _configure(r1, ["router bgp 65000", "neighbor {} shutdown".format(R3)])
    _expect(
        r1,
        {
            "65000:101": [("65000:101", [R2])],
            "*:102": [("65002:102", [R2])],
            "4200000003:102": [],
            "*:103": [],
            # r2 has the route that both had
            "*:104": [("65000:104", [R2])],
        },
    )

    _configure(r1, ["router bgp 65000", "no neighbor {} shutdown".format(R3)])
    _expect(
        r1,
        {
            # It no longer has routes in vrf-101
            "65000:101": [("65000:101", [R2])],
            "*:102": [("65002:102", [R2]), ("4200000003:102", [R3])],
            "*:103": [("65003:103", [R3]), ("192.168.0.3:103", [R3])],
            "*:104": [("65000:104", [R2]), ("65003:104", [R3])],
        },
    )


def test_rt_tracker_rt_change():
    """
    A route that a peer sends again with other route targets, without a
    withdraw, is tracked with the route targets that it has: r3 adds a route
    target to the routes that it sends, then no longer does.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r3 = tgen.gears["r3"]

    # What r3 is tracked with, for its 3 routes, and is still to be
    others = {
        "*:102": [("65002:102", [(R2, 1)]), ("4200000003:102", [(R3, 1)])],
        "*:103": [("65003:103", [(R3, 1)]), ("192.168.0.3:103", [(R3, 1)])],
        "*:104": [("65000:104", [(R2, 1)]), ("65003:104", [(R3, 1)])],
    }
    _expect(r1, dict(others, **{"*:105": []}), detail=True)

    _configure(
        r3,
        [
            "route-map RM-ADD-RT permit 10",
            "set extcommunity rt 65003:105",
            "router bgp 65000",
            "address-family l2vpn evpn",
            "neighbor 192.168.2.1 route-map RM-ADD-RT out",
        ],
    )
    r3.vtysh_cmd("clear bgp l2vpn evpn 192.168.2.1 soft out")
    _expect(
        r1,
        dict(others, **{"*:105": [("65003:105", [(R3, 3)])]}),
        detail=True,
    )

    _configure(
        r3,
        [
            "router bgp 65000",
            "address-family l2vpn evpn",
            "no neighbor 192.168.2.1 route-map RM-ADD-RT out",
        ],
    )
    r3.vtysh_cmd("clear bgp l2vpn evpn 192.168.2.1 soft out")
    _expect(r1, dict(others, **{"*:105": [], "65003:105": []}), detail=True)


def test_rt_tracker_rt_threshold():
    """
    A route target that was tracked when the threshold between the general and
    the VPC route targets is changed is found when its routes are withdrawn,
    among the ones that it was put with.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]
    r2 = tgen.gears["r2"]

    # 65002:102 of r2 is a general route target, and would be a VPC one now
    _configure(r1, ["rt-tracker vpc-threshold 102"])
    _configure(
        r2,
        [
            "router bgp 65000 vrf vrf-102",
            "address-family ipv4 unicast",
            "no network 10.0.102.2/32",
        ],
    )
    _expect(r1, {"65002:102": [], "*:102": [("4200000003:102", [R3])]})

    output = r1.vtysh_cmd("show rt-tracker peer {}".format(R2))
    assert "General RTs: 65000:101 65000:104\n" in output, output
    assert "65002:102" not in output, output

    # Tracked again, it is a VPC one
    _configure(
        r2,
        [
            "router bgp 65000 vrf vrf-102",
            "address-family ipv4 unicast",
            "network 10.0.102.2/32",
        ],
    )
    _expect(r1, {"*:102": [("65002:102", [R2]), ("4200000003:102", [R3])]})

    output = r1.vtysh_cmd("show rt-tracker peer {}".format(R2))
    assert "VPC RTs: 65002:102\n" in output, output
    assert "General RTs: 65000:101 65000:104\n" in output, output

    _configure(r1, ["no rt-tracker vpc-threshold"])


def test_rt_tracker_rt_refused():
    """
    A route target that is malformed is refused, and a wildcard that is not
    all of what is before the colon.
    """
    tgen = get_topogen()
    if tgen.routers_have_failure():
        pytest.skip(tgen.errors)

    r1 = tgen.gears["r1"]

    for rt in ("*", "*101", "*:", "*:abc", "*:101abc", "*1:101", "101", "abc:101"):
        output = r1.vtysh_cmd("show rt-tracker rt {}".format(rt))
        assert "Malformed Route Target" in output, "rt {}: {}".format(rt, output)


def test_memory_leak():
    "Run the memory leak test and report results."
    tgen = get_topogen()
    if not tgen.is_memleak_enabled():
        pytest.skip("Memory leak test/report is disabled")

    tgen.report_memory_leaks()


if __name__ == "__main__":
    args = ["-s"] + sys.argv[1:]
    sys.exit(pytest.main(args))
