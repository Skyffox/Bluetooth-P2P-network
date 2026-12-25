"""
A node of the network as known by this node.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

BUFFER_SIZE = 32768
# A message id seen again after this many seconds is treated as a new message rather than a duplicate.
DUPLICATE_WINDOW_SECONDS = 120


class Client:
    """A node of the network, with its socket if it is directly connected to this node."""

    def __init__(self, mac: str, sock: Any) -> None:
        """Create the client.

        Args:
            mac: The mac address of the node.
            sock: The socket to the node, or None if it is not directly connected.
        """
        self.mac = mac.upper()
        self.socket = sock

        self.accepted = False

        # Receive state: the bytes from this client that are not processed yet, their number, and the length of the
        # message being received (-1 as message_length while its length prefix has not been read).
        self.total_message_length = BUFFER_SIZE
        self.message = b""
        self.message_length = -1

        self.message_numbers: dict[int, datetime] = {}
        self.routing_nodes: list[str] = []

        self.bytes_sent = 0
        self.bytes_received = 0

    def check_valid_message_id(self, message_id: int) -> bool:
        """Check whether a message id is new, to drop duplicates of messages that arrive over several routes.

        An id counts as new if it was not seen before, or if it was last seen more than DUPLICATE_WINDOW_SECONDS ago
        (sequence numbers wrap around).

        Args:
            message_id: The sequence number of a received message.

        Returns:
            True if the message should be processed.
        """
        now = datetime.now()
        last_seen = self.message_numbers.get(message_id)
        if last_seen is not None and (now - last_seen).total_seconds() <= DUPLICATE_WINDOW_SECONDS:
            return False

        self.message_numbers[message_id] = now
        return True
