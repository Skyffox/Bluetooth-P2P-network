"""
The handler connects the GUI to the Bluetooth node: it turns GUI commands into network messages and received
messages into GUI updates.
"""

from __future__ import annotations

import logging
import math
import os
import time
from queue import Queue
from threading import Thread
from typing import Any

from src.bluetooth_node.blue_node import BlueNode
from src.monitor.monitor import time_millis
from src.packets.packets import ChatTypes, CommandTypes, NetworkTypes, chat_message_decode, chat_message_encode, is_valid_mac_address

FILE_FOLDER = "data/"
# Files are sent in chunks of this many bytes; each chunk is preceded by its 2-byte index.
FILE_CHUNK_SIZE = 32000
PING_LOG_FILE = "logs/ping_rtt_3hop.txt"
# Poll the queues 180 times per second.
POLL_INTERVAL_SECONDS = 1 / 180
SYSTEM = "SYSTEM"


def _clean_message(message: str) -> str:
    """Return the message up to its first null character, which is where the padding of the message starts."""
    return message.split("\x00")[0]


class Handler:
    """Passes commands from the GUI to the Bluetooth node and received messages from the node to the GUI."""

    def __init__(self, data_queue: Queue, gui_input: Queue, gui_output: Queue, blue_node: BlueNode, mac: str) -> None:
        """Create the handler.

        Args:
            data_queue: Messages received by the Bluetooth node.
            gui_input: Updates for the GUI.
            gui_output: Commands from the GUI.
            blue_node: The Bluetooth node.
            mac: The mac address of this node.
        """
        self.connected_nodes: dict[str, str] = {}

        self.blue_node = blue_node
        self.mac = mac

        self.data_queue = data_queue
        self.gui_input_queue = gui_input
        self.gui_output_queue = gui_output

        self.username = ""
        # Username per mac address.
        self.usernames: dict[str, str] = {}
        # Per sender of a file being received: the file name, the number of chunks and the chunks received so far.
        self.file_data: dict[str, dict[str, Any]] = {}
        self.file_folder = FILE_FOLDER

    def show_system_message(self, message: str) -> None:
        """Show a message from the application itself in the chat."""
        self.gui_input_queue.put((ChatTypes.MESSAGE, (SYSTEM, message)))

    def handle_broadcast(self, sender_mac: str, packet: bytes) -> None:
        """Handle a broadcast chat message.

        Args:
            sender_mac: The mac address of the sender.
            packet: The chat message.
        """
        chat_type, data = chat_message_decode(packet)

        if chat_type == ChatTypes.MESSAGE:
            message = _clean_message(data.decode("utf-8"))
            self.gui_input_queue.put((ChatTypes.MESSAGE, (self._get_username(sender_mac), message)))

        elif chat_type == ChatTypes.JOIN_CHAT:
            name = _clean_message(data.decode("utf-8"))
            self.usernames[sender_mac.upper()] = name
            self.show_system_message(f"{name} has joined chat.")

    def handle_direct(self, sender_mac: str, packet: bytes) -> None:
        """Handle a direct chat message.

        Args:
            sender_mac: The mac address of the sender.
            packet: The chat message.
        """
        chat_type, data = chat_message_decode(packet)

        if chat_type == ChatTypes.REQUEST_NAMES:
            names = [f"{mac},{name}" for mac, name in self.usernames.items()] + [f"{self.mac},{self.username}"]
            self.send_direct(ChatTypes.SEND_NAMES, sender_mac, ";".join(names))

        elif chat_type == ChatTypes.SEND_NAMES:
            pairs = [entry.split(",", 1) for entry in data.decode("utf-8").split(";") if "," in entry]
            self.usernames = {mac: name for mac, name in pairs if name != self.username}

        elif chat_type == ChatTypes.MESSAGE:
            message = data.decode("utf-8")
            self.gui_input_queue.put((ChatTypes.MESSAGE, (f"{self._get_username(sender_mac)} whispered", message)))

        elif chat_type == ChatTypes.SEND_FILE:
            self.handle_file(sender_mac, data)

        elif chat_type == ChatTypes.SEND_NEW_FILE:
            self.handle_new_file(sender_mac, data)

        elif chat_type == ChatTypes.PING:
            self.handle_ping(sender_mac, data)

        elif chat_type == ChatTypes.PONG:
            round_trip = time_millis() - int(data.decode("utf-8"))
            with open(PING_LOG_FILE, "a+", encoding="utf-8") as file:
                file.write(f"{round_trip}\n")
            self.show_system_message(f"Ping returned with RTT time {round_trip / 1000.0:f}")

    def handle_ping(self, sender_mac: str, data: bytes) -> None:
        """Answer a ping with a pong that carries the same timestamp.

        Args:
            sender_mac: The mac address of the sender.
            data: The timestamp of the ping.
        """
        self.send_direct(ChatTypes.PONG, sender_mac, data.decode())
        self.gui_input_queue.put((ChatTypes.MESSAGE, (sender_mac, "Received ping")))

    def handle_new_file(self, sender_mac: str, data: bytes) -> None:
        """Start receiving a file: the message holds its name and its number of chunks.

        Args:
            sender_mac: The mac address of the sender.
            data: The file name and the number of chunks, separated by a space.
        """
        name, chunk_count = data.decode("utf-8").rsplit(" ", 1)
        # Only keep the file name itself, so a sender can not write outside the data folder.
        name = os.path.basename(name)
        self.file_data[sender_mac] = {"name": name, "chunks": int(chunk_count), "received": []}
        self.show_system_message(f"{self._get_username(sender_mac)} sent you {name} split over {chunk_count} packets.")

        if int(chunk_count) == 0:
            self._save_file(sender_mac)

    def handle_file(self, sender_mac: str, data: bytes) -> None:
        """Store a chunk of a file and save the file when its last chunk has arrived.

        Args:
            sender_mac: The mac address of the sender.
            data: The 2-byte chunk index followed by the chunk.
        """
        transfer = self.file_data.get(sender_mac)
        if transfer is None:
            logging.warning("Received a file chunk from %s without a file announcement", sender_mac)
            return

        index = int.from_bytes(data[:2], "big")
        transfer["received"].append((index, data[2:]))

        if index == transfer["chunks"] - 1:
            self._save_file(sender_mac)

    def _save_file(self, sender_mac: str) -> None:
        """Write a completely received file to the data folder.

        Args:
            sender_mac: The mac address of the sender.
        """
        transfer = self.file_data.pop(sender_mac)
        self.show_system_message("File is done downloading.")

        content = b"".join(chunk for _, chunk in sorted(transfer["received"], key=lambda item: item[0]))
        with open(os.path.join(self.file_folder, transfer["name"]), "wb") as file:
            file.write(content)

    def handle_message(self, message_type: NetworkTypes, data: Any) -> None:
        """Handle a message from the Bluetooth node according to its type.

        Args:
            message_type: The type of the message.
            data: The content of the message, which depends on the type.
        """
        if message_type == NetworkTypes.JOIN_INFO:
            name, address = data
            self.show_system_message(f"Joined server {name} at address {address}")

        elif message_type == NetworkTypes.BROADCAST_MESSAGE:
            self.handle_broadcast(*data)

        elif message_type == NetworkTypes.NODES_FOUND_RESULT:
            self.gui_input_queue.put((ChatTypes.NODES, data))

        elif message_type == NetworkTypes.DIRECT_MESSAGE:
            self.handle_direct(*data)

        elif message_type == NetworkTypes.EXIT:
            mac = data
            self.show_system_message(f"{self._get_username(mac)} ({mac}) has left the server")
            self.usernames.pop(mac, None)

    def send_broadcast(self, msg_type: ChatTypes, line: str) -> None:
        """Broadcast a chat message to all nodes in the network.

        Args:
            msg_type: The chat message type.
            line: The message.
        """
        packet = chat_message_encode(msg_type, line.encode("utf-8"))
        self.blue_node.send_broadcast_message(packet)

    def send_direct(self, msg_type: ChatTypes, dest: str, line: str) -> None:
        """Send a chat message to one node.

        Args:
            msg_type: The chat message type.
            dest: The mac address of the destination.
            line: The message.
        """
        packet = chat_message_encode(msg_type, line.encode("utf-8"))
        self.blue_node.send_direct(dest, packet)

    def send_file(self, receiver: str, filename: str) -> None:
        """Send a file from the data folder to one node.

        Args:
            receiver: The username or mac address of the receiver.
            filename: The name of the file in the data folder.
        """
        receiver_mac = self._find_mac_from_name(receiver)
        path = os.path.join(self.file_folder, filename)
        try:
            chunk_count = math.ceil(os.path.getsize(path) / FILE_CHUNK_SIZE)

            packet = chat_message_encode(ChatTypes.SEND_NEW_FILE, f"{filename} {chunk_count}".encode("utf-8"))
            self.blue_node.send_direct(receiver_mac, packet)

            with open(path, "rb") as file:
                for index in range(chunk_count):
                    chunk = file.read(FILE_CHUNK_SIZE)
                    packet = chat_message_encode(ChatTypes.SEND_FILE, index.to_bytes(2, "big") + chunk)
                    self.blue_node.send_direct(receiver_mac, packet)

        except OSError:
            logging.error("File %s does not exist.", path)

    def list_network(self) -> None:
        """Show all nodes in the network in the GUI."""
        self.gui_input_queue.put((ChatTypes.NETWORK, self.usernames))

    def list_connected(self) -> None:
        """Show the directly connected nodes in the GUI."""
        client_macs = [client.mac for client in self.blue_node.clients.get_connected_clients()]
        self.connected_nodes = {mac: name for mac, name in self.usernames.items() if mac in client_macs}
        self.gui_input_queue.put((ChatTypes.NETWORK, self.connected_nodes))

    def _resolve_destination(self, name: str) -> str | None:
        """Return the mac address for a username or mac address, or tell the user it is invalid.

        Args:
            name: A username or mac address.

        Returns:
            The mac address, or None if it is not valid.
        """
        mac_address = self._find_mac_from_name(name)
        if not is_valid_mac_address(mac_address):
            self.show_system_message(f"The given username/mac [{mac_address}] was invalid.")
            return None
        return mac_address

    def exec_gui(self, line: str) -> None:
        """Execute a line typed in the GUI: a command, or otherwise a message to everyone.

        Args:
            line: The typed line.
        """
        command = line.split(" ", 1)[0]

        if command in ("!direct", "!pm"):
            parts = line.split(" ", 2)
            if len(parts) < 3:
                self.show_system_message("Correct syntax: (!direct|!pm) (username|mac) message")
                return
            mac_address = self._resolve_destination(parts[1])
            if mac_address is not None:
                self.send_direct(ChatTypes.MESSAGE, mac_address, parts[2])

        elif command == "!list":
            self.list_network()

        elif command == "!l":
            self.list_connected()

        elif command == "!upload":
            parts = line.split(" ", 2)
            if len(parts) == 3:
                self.send_file(parts[1], parts[2])

        elif command == "!ping":
            parts = line.split(" ", 1)
            if len(parts) < 2:
                return
            mac_address = self._resolve_destination(parts[1])
            if mac_address is not None:
                self.send_direct(ChatTypes.PING, mac_address, str(time_millis()))

        else:
            self.send_broadcast(ChatTypes.MESSAGE, _clean_message(line))

    def exec_connect(self, selection: tuple[int, str]) -> None:
        """Join a network: connect to the selected node, announce the nickname and request the usernames.

        Args:
            selection: The index of the selected node in reach (negative to create a new network) and the nickname.
        """
        index, nickname = selection
        self.username = nickname
        if index < 0:
            return

        host_mac = self.blue_node.nearby_nodes[index]["host"]
        self.blue_node.connect_node(index)
        self.send_broadcast(ChatTypes.JOIN_CHAT, nickname)
        self.send_direct(ChatTypes.REQUEST_NAMES, host_mac, "")

    def exec_refresh(self) -> None:
        """Search for nodes in reach and tell the GUI when the search has finished."""
        nodes_thread = Thread(target=self.blue_node.find_nodes, name="NodesThread", daemon=True)
        nodes_thread.start()
        nodes_thread.join()

        self.gui_input_queue.put((CommandTypes.REFRESH, "(Refresh) Searching for nodes has finished"))

    def exec_back(self) -> None:
        """Handle the GUI going back to the start screen; nothing needs to happen."""

    def handle_command(self, data: tuple[CommandTypes, Any] | None) -> None:
        """Execute a command from the GUI.

        Args:
            data: The command type and its input.
        """
        if data is None:
            return

        command, command_input = data
        if command == CommandTypes.GUI:
            self.exec_gui(command_input)
        elif command == CommandTypes.CONNECT:
            self.exec_connect(command_input)
        elif command == CommandTypes.REFRESH:
            self.exec_refresh()
        elif command == CommandTypes.BACK:
            self.exec_back()

    def run(self) -> None:
        """Process the messages from the Bluetooth node and the commands from the GUI forever."""
        while True:
            if not self.data_queue.empty():
                packet = self.data_queue.get()
                if packet is not None:
                    message_type, data = packet
                    self.handle_message(message_type, data)

            if not self.gui_output_queue.empty():
                self.handle_command(self.gui_output_queue.get())

            time.sleep(POLL_INTERVAL_SECONDS)

    def _get_username(self, mac: str) -> str:
        """Return the username of a mac address, or the mac address itself if the username is unknown."""
        return self.usernames.get(mac, mac)

    def _find_mac_from_name(self, name: str) -> str:
        """Return the mac address of the first node with a username, or the name itself if there is none.

        Args:
            name: A username or mac address.

        Returns:
            The mac address that belongs to the username, or the original string.
        """
        return next((mac for mac, username in self.usernames.items() if username == name), name)
