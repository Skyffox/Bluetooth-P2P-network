"""
Emulation of PyBluez RFCOMM sockets with local TCP sockets, used to simulate a network on one machine.
"""

from __future__ import annotations

import socket
import sys
from typing import Any

RFCOMM = 3
PORT_ANY = 0
# Length of a mac address in its colon notation, which a connecting socket sends first.
MAC_ADDRESS_LENGTH = 17
# How long realistic_send waits for a byte to test whether the connection is still alive.
ALIVE_TEST_TIMEOUT_SECONDS = 0.25


class BluetoothError(IOError):
    """Emulates bluetooth.BluetoothError; the message starts with the error number, e.g. "(104, ...)"."""


def setup_simulation(arg: str) -> None:
    """Configure the emulated sockets from the SIM command line argument.

    The argument is mac0-name0-port0+mac1-name1-port1+..., where the first device is this node and the others are
    its neighbours.

    Args:
        arg: The SIM command line argument.
    """
    # This runs while the modules are imported, before logging is configured, so it prints instead of logging.
    print(f"Arg: {arg}")
    devices = arg.split("+")
    BluetoothSocket.on = True
    BluetoothSocket.my_mac, _, my_port = devices[0].split("-")
    BluetoothSocket.my_server_port = int(my_port)

    # Set the title of the terminal window.
    print(f"\33]0;{BluetoothSocket.my_mac} at {BluetoothSocket.my_server_port}\a", end="")
    sys.stdout.flush()

    for device in devices[1:]:
        neighbor_mac, neighbor_name, neighbor_port = device.split("-")
        BluetoothSocket.neighbor_nodes.append({"host": neighbor_mac, "name": neighbor_name, "port": int(neighbor_port)})


class BluetoothSocket:
    """Emulates a Bluetooth socket with a TCP socket.

    Only one server socket per process is supported. It listens on the port given in the SIM argument, and the
    virtual Bluetooth address of a connecting node is sent as the first message over the connection.
    """

    my_server_port = 0
    my_server_sock: BluetoothSocket | None = None
    neighbor_nodes: list[dict[str, Any]] = []
    my_mac = ""
    on = False

    def __init__(self, connection_type: int, sock: socket.socket | None = None) -> None:  # pylint: disable=unused-argument
        """Create the socket.

        Args:
            connection_type: The Bluetooth protocol; ignored, as only RFCOMM is emulated.
            sock: An existing TCP socket to wrap, or None to create one.
        """
        self.sock = sock if sock is not None else socket.socket(socket.AF_INET, socket.SOCK_STREAM)

        self.listen = self.sock.listen
        # The plain TCP send is used instead of realistic_send, which is too slow for the heartbeat algorithm.
        self.send = self.sock.send
        self.close = self.sock.close
        self.fileno = self.sock.fileno
        self.received = b""

    @staticmethod
    def neighbor_exists(mac: str) -> bool:
        """Check whether a node is a neighbour according to the SIM argument.

        Args:
            mac: The Bluetooth address of the node.

        Returns:
            True if the node is a neighbour.
        """
        return any(neighbor["host"] == mac for neighbor in BluetoothSocket.neighbor_nodes)

    def getsockname(self) -> tuple[str, int]:
        """Return the virtual Bluetooth address of this node and the port of the socket."""
        _, port = self.sock.getsockname()
        return self.my_mac, port

    def connect(self, virtual_address: tuple[str, int]) -> None:
        """Connect to a neighbour and send it the virtual Bluetooth address of this node.

        Args:
            virtual_address: The virtual Bluetooth address and port of the neighbour.

        Raises:
            BluetoothError: If the node is not a neighbour or refuses the connection.
        """
        if not BluetoothSocket.neighbor_exists(virtual_address[0]):
            raise BluetoothError("(112, 'Host is down')")
        try:
            self.sock.connect(("localhost", virtual_address[1]))
        except ConnectionRefusedError:
            raise BluetoothError("(111, 'Connection refused')") from None
        self.sock.send(self.my_mac.encode())

    def bind(self, virtual_address: tuple[str, int]) -> None:  # pylint: disable=unused-argument
        """Bind the TCP socket to the server port from the SIM argument.

        Args:
            virtual_address: The Bluetooth address and port to bind to; ignored, as other nodes connect to the port
                from the SIM argument.
        """
        self.sock.bind(("localhost", BluetoothSocket.my_server_port))
        BluetoothSocket.my_server_sock = self

    def accept(self) -> tuple[BluetoothSocket, tuple[str, int]]:
        """Accept a connection and read the virtual Bluetooth address of the connecting node.

        Returns:
            The socket of the connection and the virtual Bluetooth address and port of the node.
        """
        client_sock, client_info = self.sock.accept()
        virtual_mac = client_sock.recv(MAC_ADDRESS_LENGTH).decode()
        return BluetoothSocket(PORT_ANY, sock=client_sock), (virtual_mac, client_info[1])

    def realistic_send(self, data: bytes, flags: int = 0) -> int:
        """Send data like a Bluetooth socket, which fails immediately when the connection is broken.

        A TCP socket only notices a broken connection when receiving, so one byte is received first. That byte is
        kept in a buffer for the next recv.

        Args:
            data: The data to send.
            flags: The flags for socket.send.

        Returns:
            The number of bytes sent.

        Raises:
            BluetoothError: If the connection was reset.
        """
        self.sock.settimeout(ALIVE_TEST_TIMEOUT_SECONDS)
        try:
            received = self.sock.recv(1)
        except socket.timeout:
            received = None
        finally:
            self.sock.settimeout(None)

        if received is not None:
            if not received:
                raise BluetoothError("(104, 'Connection reset by peer')")
            self.received += received

        return self.sock.send(data, flags)

    def recv(self, buflen: int, flags: int = 0) -> bytes:
        """Receive data, preceded by any byte kept by realistic_send.

        Args:
            buflen: The maximum number of bytes to receive.
            flags: The flags for socket.recv.

        Returns:
            The received data.

        Raises:
            BluetoothError: If the connection was reset.
        """
        try:
            out = self.sock.recv(buflen, flags)
        except ConnectionResetError:
            out = b""  # Some platforms report a closed peer as a reset instead of an empty read.

        if not out:
            raise BluetoothError("(104, 'Connection reset by peer')")

        if self.received:
            out = self.received + out
            self.received = b""
        return out
