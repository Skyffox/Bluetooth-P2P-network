"""
The collection of all nodes in the network that this node knows of.
"""

from __future__ import annotations

from typing import Any

from src.bluetooth_node.client import Client


class ClientList:
    """All known nodes, both directly connected ones and ones reachable through other nodes."""

    def __init__(self) -> None:
        """Create an empty client list."""
        self._clients: list[Client] = []

    def add_client(self, client: Client) -> None:
        """Add a client unless a client with the same mac address is already known.

        Args:
            client: The client to add.
        """
        client.mac = client.mac.upper()

        if self.get_client_by_mac(client.mac) is None:
            self._clients.append(client)

    def remove_client(self, client: Client) -> None:
        """Remove a client from the list.

        Args:
            client: The client to remove.
        """
        self._clients.remove(client)

    def get_connected_clients(self) -> list[Client]:
        """Return all directly connected clients."""
        return [client for client in self._clients if client.socket is not None]

    def get_clients(self) -> list[Client]:
        """Return all clients."""
        return self._clients

    def get_client_by_mac(self, mac: str) -> Client | None:
        """Return the client with the given mac address.

        Args:
            mac: The mac address of the client.

        Returns:
            The client, or None if it is unknown.
        """
        mac = mac.upper()
        return next((client for client in self._clients if client.mac == mac), None)

    def get_client_by_sock(self, sock: Any) -> Client | None:
        """Return the client that is connected through the given socket.

        Args:
            sock: The socket of the client.

        Returns:
            The client, or None if no client uses this socket.
        """
        return next((client for client in self._clients if client.socket == sock), None)

    def get_client_macs(self) -> list[str]:
        """Return the mac addresses of all clients."""
        return [client.mac for client in self._clients]

    def get_client_sockets(self) -> list[Any]:
        """Return the sockets of all directly connected clients."""
        return [client.socket for client in self._clients if client.socket is not None]

    def get_client_amount(self) -> int:
        """Return the number of clients."""
        return len(self._clients)
