"""
Binary encoding of the network and chat messages.
"""

from __future__ import annotations

import re
import struct
from enum import Enum

# Network header: message type (H), sequence number (H), sender mac + upper 2 bytes of the destination mac (Q),
# lower 4 bytes of the destination mac (L) and the forward flag (B).
MESSAGE_FORMAT = struct.Struct("!2HQLB")
CHAT_MESSAGE_FORMAT = struct.Struct("!1i")

# The sequence number is packed as an unsigned short.
MAX_SEQUENCE_NUMBER = 0xFFFF
BROADCAST_MAC = "00:00:00:00:00:00"

MAC_ADDRESS_PATTERN = re.compile(r"([a-fA-F0-9]{2}:?){6}")


class NetworkTypes(Enum):
    """Types of the messages that maintain the network."""

    NETWORK_JOIN_REQUEST = 1
    NETWORK_JOIN_RESPONSE = 2

    JOIN_INFO = 3
    NODES_FOUND_RESULT = 4
    ANNOUNCE_NODE = 5

    BROADCAST_MESSAGE = 6

    DIRECT_MESSAGE = 9
    EXIT = 10
    NO_ROUTE = 11
    EXIST = 12

    SEND_TOP_TO_JOINING_NODE = 13
    SEND_TOP_TO_JOINED_NODE = 14
    TOP_UPDATE = 15
    NODE_DISCONNECTED = 16


class BroadcastTypes(Enum):
    """Values of the forward flag of a broadcast message."""

    FORWARD = 0
    NOFORWARD = 1


class ChatTypes(Enum):
    """Types of the chat messages carried inside network messages."""

    JOIN_CHAT = 1
    LEAVE_CHAT = 2

    MESSAGE = 3

    NODES = 4
    NETWORK = 5

    REQUEST_NAMES = 6
    SEND_NAMES = 7

    SEND_FILE = 8
    SEND_NEW_FILE = 9

    PING = 10
    PONG = 11


class CommandTypes(Enum):
    """Commands sent from the GUI to the handler."""

    CONNECT = 1
    GUI = 2
    REFRESH = 3
    BACK = 4


def is_valid_mac_address(address: str) -> bool:
    """Check whether a string is a mac address, with or without colons.

    Args:
        address: The string to check.

    Returns:
        True if the string is a valid mac address.
    """
    return MAC_ADDRESS_PATTERN.fullmatch(address) is not None


def mac_to_int(address: str) -> int:
    """Convert a mac address to the integer it represents."""
    return int(address.upper().replace(":", ""), 16)


def int_to_mac(value: int) -> str:
    """Convert an integer to a mac address in the lowercase colon notation."""
    hex_digits = f"{value:012x}"
    return ":".join(hex_digits[i:i + 2] for i in range(0, len(hex_digits), 2))


def message_encode(msg_type: NetworkTypes, msg_sequence: int, sender_mac: str, message_bytes: bytes, dest_mac: str = BROADCAST_MAC,
                   forward: int = 1) -> bytes:
    """Encode a network message into its binary format.

    Args:
        msg_type: The message type.
        msg_sequence: The sequence number of the message.
        sender_mac: The mac address of the sender.
        message_bytes: The payload of the message.
        dest_mac: The destination mac address (for direct messages).
        forward: Whether receivers of a broadcast should forward it (1) or not (0).

    Returns:
        The header followed by the payload.

    Raises:
        ValueError: If the sequence number does not fit in the header or a mac address is invalid.
    """
    if not 0 <= msg_sequence <= MAX_SEQUENCE_NUMBER:
        raise ValueError(f"Message sequence number {msg_sequence} does not fit in the header (0 to {MAX_SEQUENCE_NUMBER})")

    if not is_valid_mac_address(sender_mac) or not is_valid_mac_address(dest_mac):
        raise ValueError("Sender or destination mac address not valid")

    sender_int = mac_to_int(sender_mac)
    dest_int = mac_to_int(dest_mac)

    # There is no struct type for 6 bytes, so the 12 bytes of both addresses are packed as an 8-byte long holding the
    # sender and the upper 2 bytes of the destination, followed by a 4-byte int holding the rest of the destination.
    sender_int <<= 16
    sender_int ^= dest_int >> 32
    dest_int &= 2**32 - 1

    return MESSAGE_FORMAT.pack(msg_type.value, msg_sequence, sender_int, dest_int, forward) + message_bytes


def message_decode(buffer: bytes) -> tuple[NetworkTypes, str, str, int, int, bytes]:
    """Decode a binary network message.

    Args:
        buffer: The binary message.

    Returns:
        The message type, sender mac, destination mac, sequence number, forward flag and payload.
    """
    msg_type, msg_sequence, sender_int, dest_int, forward = MESSAGE_FORMAT.unpack(buffer[:MESSAGE_FORMAT.size])
    message_bytes = buffer[MESSAGE_FORMAT.size:]

    # Undo the packing of the two addresses, see message_encode.
    dest_int ^= (sender_int & (2**16 - 1)) << 32
    sender_int >>= 16

    return NetworkTypes(msg_type), int_to_mac(sender_int), int_to_mac(dest_int), msg_sequence, forward, message_bytes


def chat_message_encode(chat_type: ChatTypes, message: bytes) -> bytes:
    """Encode a chat message into its binary format.

    Args:
        chat_type: The chat message type.
        message: The payload of the message.

    Returns:
        The chat header followed by the payload.
    """
    return CHAT_MESSAGE_FORMAT.pack(chat_type.value) + message


def chat_message_decode(buffer: bytes) -> tuple[ChatTypes, bytes]:
    """Decode a binary chat message.

    Args:
        buffer: The binary message.

    Returns:
        The chat message type and the payload.
    """
    msg_type = CHAT_MESSAGE_FORMAT.unpack(buffer[:CHAT_MESSAGE_FORMAT.size])[0]
    return ChatTypes(msg_type), buffer[CHAT_MESSAGE_FORMAT.size:]
