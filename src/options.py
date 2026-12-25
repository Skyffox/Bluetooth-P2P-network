"""
Command line options that decide which algorithms the application runs with.
"""

from __future__ import annotations

from typing import NamedTuple


class Monitoring:
    """Values of the MON argument."""

    off = 0
    on = 1


class TopologyDetectionMethod:
    """How a node keeps track of the network topology."""

    on_change = 0
    heartbeat = 1


class BroadcastMethod:
    """How a node forwards broadcast messages."""

    normal = 0
    optimized = 1


class RoutingMethod:
    """How a node routes direct messages."""

    broadcast = 0
    direct = 1


class Args:
    """Positions of the command line arguments in sys.argv."""

    monitoring = 1
    arg = 2
    simulation = 3


class Algorithms(NamedTuple):
    """The combination of algorithms selected by the ARG argument."""

    topology_detection: int
    broadcast: int
    routing: int
    description: str


# The algorithms per value of the ARG argument, as documented in USAGE.
ALGORITHMS = {
    0: Algorithms(TopologyDetectionMethod.heartbeat, BroadcastMethod.normal, RoutingMethod.broadcast,
                  "Heartbeat & Normal broadcasting & Broadcast routing"),
    1: Algorithms(TopologyDetectionMethod.on_change, BroadcastMethod.normal, RoutingMethod.direct,
                  "On_change & Normal broadcasting & Direct routing"),
    2: Algorithms(TopologyDetectionMethod.on_change, BroadcastMethod.optimized, RoutingMethod.direct,
                  "On_change & Optimized broadcasting & Direct routing"),
    3: Algorithms(TopologyDetectionMethod.on_change, BroadcastMethod.optimized, RoutingMethod.broadcast,
                  "On_change & Optimized broadcasting & Broadcast routing"),
}

USAGE = """\
This application needs at least 2 arguments MON, ARG. The final argument SIM is optional and taken care of by the
simulation ui.

MON VALUE	MEANING
0		monitor off
1		monitor on

ARG VALUE	TOP DETECTION	BROADCAST		ROUTING
0		heartbeat	normal broadcast	broadcast
1		on change	normal broadcast	direct
2		on change	optimized broadcast	direct
3		on change	optimized broadcast	broadcast

SIM needs only to be specified in case of a simulation. It accepts a string in the following form:
mac0-name0-port0+mac1-name1-port1

mac0, name0 and port0 refer to the port, name and Bluetooth adress of this chat application while all other mac, name
and port values refer to neighboring chat applications.
"""
