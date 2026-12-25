"""
The node that connects to the Bluetooth network in the area and maintains it.
"""

from __future__ import annotations

import json
import logging
import select
import sys
import time
from datetime import datetime
from queue import Queue
from threading import Lock, Thread
from typing import Any

import networkx as nx

from src.bluetooth_node.client import BUFFER_SIZE, Client
from src.bluetooth_node.client_list import ClientList
from src.options import ALGORITHMS, Args, BroadcastMethod, RoutingMethod, TopologyDetectionMethod
from src.packets.packets import MAX_SEQUENCE_NUMBER, NetworkTypes, message_decode, message_encode

SIMULATION = len(sys.argv) == 4

if SIMULATION:
    from src.bluetooth_node.rfcomm_sim import PORT_ANY, RFCOMM, BluetoothError, BluetoothSocket, setup_simulation

    setup_simulation(sys.argv[Args.simulation])

    def advertise_service(*args: Any, service_id: str) -> None:  # pylint: disable=unused-argument
        """Do nothing: simulated nodes know their neighbours from the command line."""

    def find_service(*args: Any, **kwargs: Any) -> list[dict]:  # pylint: disable=unused-argument
        """Find no services: simulated nodes know their neighbours from the command line."""
        return []
else:
    from bluetooth import PORT_ANY, RFCOMM, BluetoothError, BluetoothSocket, advertise_service, find_service

NODES_FILE = "nodes.json"
# Maximum number of pending connections on the server socket.
LISTEN_BACKLOG = 1000
# A node refuses new nodes once it knows this many.
MAX_NETWORK_SIZE = 10

HEARTBEAT_PERIOD_SECONDS = 3
HEARTBEAT_TIMEOUT_SECONDS = 9
SELECT_TIMEOUT_SECONDS = 1

# Error codes in the messages of BluetoothError.
CONNECTION_RESET = "104"
HOST_DOWN = "112"


def error_code(error: BluetoothError) -> str:
    """Return the error number from a BluetoothError, whose message looks like "(104, 'Connection reset by peer')"."""
    return str(error.args[0])[1:4]


def encode_topology(graph: nx.Graph) -> bytes:
    """Serialise a topology graph to JSON bytes.

    JSON is used instead of pickle, because unpickling data received from other nodes can execute arbitrary code.

    Args:
        graph: The topology.

    Returns:
        The nodes and edges of the graph as JSON.
    """
    return json.dumps({"nodes": list(graph.nodes()), "edges": [list(edge) for edge in graph.edges()]}).encode()


def decode_topology(data: bytes) -> nx.Graph:
    """Rebuild a topology graph from the JSON bytes made by encode_topology.

    Args:
        data: The serialised topology.

    Returns:
        The topology graph.
    """
    topology = json.loads(data.decode())
    graph = nx.Graph()
    graph.add_nodes_from(topology["nodes"])
    graph.add_edges_from(topology["edges"])
    return graph


class BlueNode:
    """A node of the Bluetooth network: it connects to other nodes, forwards their messages and tracks the topology."""

    def __init__(self, uuid: str, queue: Queue, mac: str) -> None:
        """Create the node and its server socket.

        Args:
            uuid: The service uuid that identifies this application.
            queue: The queue in which received messages are put for the handler.
            mac: The mac address of the Bluetooth adapter.
        """
        # Node status for monitoring.
        self.status = "starting"

        self.clients = ClientList()

        # Last time an EXIST message was received from every node, for the heartbeat algorithm.
        self.heartbeat_network: dict[str, datetime] = {}

        self.nearby_nodes: list[dict] = []
        self.new_nearby_nodes: list[dict] = []

        self.graph = nx.Graph()
        self.graph_lock = Lock()

        self.queue = queue

        # Identifies unique messages; increments with each message sent.
        self.sequence_number = 0

        # Server socket for incoming connections.
        self.server_sock = BluetoothSocket(RFCOMM)
        self.server_sock.bind((mac, PORT_ANY))
        self.server_sock.listen(LISTEN_BACKLOG)

        self.mac = mac
        logging.debug("MAC: %s", self.mac)

        self.set_options()

        if self.broadcast_method == BroadcastMethod.normal:
            self.send_broadcast = self.send_normal_broadcast
        else:
            self.send_broadcast = self.send_optimized_broadcast

        # Thread for listening to incoming clients.
        self.listen_thread = Thread(target=self.listen, name="ListenThread", daemon=True)

        # Thread to check for inactive peers.
        self.heartbeat_thread = Thread(target=self.heartbeat, name="HeartbeatThread", daemon=True)

        self.uuid = uuid

        self.total_received_bytes = 0
        self.total_sent_bytes = 0

        self.connecting = False

    def set_options(self) -> None:
        """Select the algorithms that the ARG command line argument asks for.

        Raises:
            ValueError: If ARG is not one of the documented values.
        """
        arg = int(sys.argv[Args.arg])
        if arg not in ALGORITHMS:
            raise ValueError(f"ARG must be one of {sorted(ALGORITHMS)}, got {arg}")

        algorithms = ALGORITHMS[arg]
        self.topology_detection_method = algorithms.topology_detection
        self.broadcast_method = algorithms.broadcast
        self.routing_method = algorithms.routing
        logging.info(algorithms.description)

    def run(self) -> None:
        """Start the node.

        1. Puts the nodes in reach (found with a service search, or from the command line in a simulation) in the
           queue, so the user can choose one to connect to.
        2. Advertises the server socket and uuid, so other devices can discover this application.
        3. Starts the listen thread, which accepts the connections of other nodes, and the heartbeat thread if the
           heartbeat algorithm is used.
        4. Keeps reading the sockets of all connected nodes and handles the received messages.
        """
        logging.info("Looking for other nodes...")

        nearby_nodes = BluetoothSocket.neighbor_nodes if SIMULATION else find_service(uuid=self.uuid)
        self.nearby_nodes = [node for node in nearby_nodes if node.get("host") != self.mac]
        self.save_nearby_nodes()

        logging.info("Nodes in reach: %s", [node["host"] for node in self.nearby_nodes])

        self.queue.put((NetworkTypes.NODES_FOUND_RESULT, self.nearby_nodes))

        logging.info("Advertising service.")
        advertise_service(self.server_sock, "BlueNode", service_id=self.uuid)

        self.listen_thread.start()

        if self.topology_detection_method == TopologyDetectionMethod.heartbeat:
            logging.info("Starting heartbeat thread.")
            self.heartbeat_thread.start()

        self.status = "idle"
        self.handle_clients()

    def save_nearby_nodes(self) -> None:
        """Write the nodes in reach to NODES_FILE."""
        with open(NODES_FILE, "w", encoding="utf-8") as file:
            json.dump(self.nearby_nodes, file, sort_keys=True, indent=4)

    def kill(self) -> None:
        """Close the connections to all clients and the server socket."""
        for sock in self.clients.get_client_sockets():
            sock.close()
        self.server_sock.close()

    def listen(self) -> None:
        """Accept connections from other nodes forever."""
        while True:
            client_sock, client_info = self.server_sock.accept()
            client = self.clients.get_client_by_mac(client_info[0])

            if client is not None:
                # This node was already known in the network.
                logging.debug("Known client %s connected directly", client_info[0])
                client.socket = client_sock
            else:
                self.clients.add_client(Client(client_info[0], client_sock))
            logging.debug("Accepted connection from %s", client_info[0])

    def heartbeat(self) -> None:
        """Remove inactive nodes and announce that this node is alive, every HEARTBEAT_PERIOD_SECONDS.

        A node that has not sent an EXIST message for HEARTBEAT_TIMEOUT_SECONDS is regarded as gone.
        """
        while True:
            time.sleep(HEARTBEAT_PERIOD_SECONDS)
            for mac, timestamp in list(self.heartbeat_network.items()):
                if (datetime.now() - timestamp).total_seconds() > HEARTBEAT_TIMEOUT_SECONDS:
                    client = self.clients.get_client_by_mac(mac)
                    if client is not None:
                        self.clients.remove_client(client)

                    del self.heartbeat_network[mac]
                    self.queue.put((NetworkTypes.EXIT, mac))

            packet = message_encode(NetworkTypes.EXIST, self.new_sequence_nr(), self.mac, b"")
            self.send_broadcast(packet)

    def send(self, sock: BluetoothSocket, data: bytes) -> None:
        """Send a message to a socket, prefixed with its length so the receiver can split the byte stream.

        Args:
            sock: The socket to send to.
            data: The message.
        """
        packet = len(data).to_bytes(2, "big") + data

        total_sent = 0
        while total_sent < len(packet):
            sent = self.disconnection_handler(sock, sock.send, packet[total_sent:])
            if sent is None:
                return  # The client disconnected.
            total_sent += sent

        # For monitoring.
        self.total_sent_bytes += len(packet)
        client = self.clients.get_client_by_sock(sock)
        if client is not None:
            # The bytes are counted from the point of view of the client.
            client.bytes_received += len(packet)

    def recv(self, sock: BluetoothSocket) -> list[bytes]:
        """Receive data from a socket and return the messages that are now complete.

        Messages are prefixed with a 2-byte length. A message, and even its length prefix, can arrive in several parts,
        and one buffer can hold several messages; unprocessed bytes are kept in the client until the rest arrives.

        Args:
            sock: The socket to receive from.

        Returns:
            The completed messages, possibly none.
        """
        client = self.clients.get_client_by_sock(sock)

        data = self.disconnection_handler(sock, sock.recv, BUFFER_SIZE)
        if data is None:
            return []

        # For monitoring; the bytes are counted from the point of view of the client.
        client.bytes_sent += len(data)
        self.total_received_bytes += len(data)

        # client.message holds the received bytes that are not processed yet; client.message_length is -1 while the
        # length prefix of the next message has not been read.
        client.message += data
        messages = []
        while True:
            if client.message_length == -1:
                if len(client.message) < 2:
                    return messages  # The length prefix is not complete yet.
                client.total_message_length = int.from_bytes(client.message[:2], "big")
                client.message = client.message[2:]

            client.message_length = len(client.message)
            if client.message_length < client.total_message_length:
                return messages

            # The message is complete; the rest of the buffer belongs to the next messages.
            messages.append(client.message[:client.total_message_length])
            client.message = client.message[client.total_message_length:]
            client.message_length = -1
            client.total_message_length = BUFFER_SIZE

    def disconnection_handler(self, sock: BluetoothSocket, func: Any, *args: Any) -> Any:
        """Call a send or receive function of a socket and register a disconnect if the connection was reset.

        Args:
            sock: The socket on which the function is called.
            func: sock.recv or sock.send.
            *args: The arguments of func.

        Returns:
            The return value of func, or None if the client disconnected.

        Raises:
            BluetoothError: Any Bluetooth error other than a connection reset.
        """
        try:
            return func(*args)
        except BluetoothError as error:
            logging.debug("BluetoothError %s thrown.", error_code(error))
            if error_code(error) != CONNECTION_RESET:
                raise

        client = self.clients.get_client_by_sock(sock)
        if client is None:
            return None  # The disconnect was already registered.

        logging.info("Client %s has disconnected.", client.mac)
        self.clients.remove_client(client)
        self.queue.put((NetworkTypes.EXIT, client.mac))

        if self.topology_detection_method == TopologyDetectionMethod.on_change:
            with self.graph_lock:
                if self.graph.has_node(client.mac):
                    self.graph.remove_node(client.mac)
            logging.debug("Topology: %s", self.graph.edges())

        self.send_packet(NetworkTypes.NODE_DISCONNECTED, data=client.mac.encode())
        return None

    def find_nodes(self) -> None:
        """Look for nearby nodes running this application and put all nodes in reach in the queue for the GUI."""
        logging.info("Finding nearby nodes.")
        self.new_nearby_nodes = find_service(uuid=self.uuid)

        if not self.new_nearby_nodes:
            logging.info("No nodes in area.")
        else:
            logging.info("Nodes found, you may go to chat")

            known_hosts = {node.get("host") for node in self.nearby_nodes}
            self.nearby_nodes += [node for node in self.new_nearby_nodes if node.get("host") not in known_hosts]
            self.save_nearby_nodes()

        self.queue.put((NetworkTypes.NODES_FOUND_RESULT, self.nearby_nodes))

    def connect_node(self, list_index: int) -> None:
        """Connect to a node in reach and ask to join its network.

        Args:
            list_index: The index of the node in the list of nodes in reach.
        """
        node = self.nearby_nodes[list_index]
        host = node["host"]
        port = node["port"]

        sock = BluetoothSocket(RFCOMM)
        sock.connect((host, port))

        client = self.clients.get_client_by_mac(host)
        if client is None:
            self.clients.add_client(Client(host, sock))
        else:
            client.socket = sock

        if self.broadcast_method == BroadcastMethod.optimized:
            with self.graph_lock:
                self.graph.add_edge(self.mac, host)
            self.connecting = True

        logging.info("Sending a connection request to %s at %s", host, port)
        self.send_login_request(sock)
        logging.info("Sending connection request done.")

    def latch_node(self, latch_mac: str, port: int) -> None:
        """Connect directly to a node that is already known in the network.

        Args:
            latch_mac: The mac address of the node.
            port: The port of the node.
        """
        logging.info("Latching to %s", latch_mac)
        client = self.clients.get_client_by_mac(latch_mac)
        if client is None:
            return  # Can not latch to a node that is unknown in the network.

        sock = BluetoothSocket(RFCOMM)

        try:
            sock.connect((latch_mac, port))
        except BluetoothError as error:
            if error_code(error) == HOST_DOWN:
                logging.info("Latch failed as host is not in reach")
            return

        client.socket = sock
        if self.topology_detection_method == TopologyDetectionMethod.on_change:
            with self.graph_lock:
                self.graph.add_edge(self.mac, latch_mac)
            self.share_topology(NetworkTypes.TOP_UPDATE)
        logging.debug("Successfully latched. Directly connected nodes: %s", [x.mac for x in self.clients.get_connected_clients()])

    def send_login_request(self, sock: BluetoothSocket) -> None:
        """Ask the node behind a socket to join its network.

        Args:
            sock: The socket of the entry node.
        """
        packet = message_encode(NetworkTypes.NETWORK_JOIN_REQUEST, self.new_sequence_nr(), self.mac, b"")
        self.send(sock, packet)

    def send_normal_broadcast(self, packet: bytes, sender_sock: BluetoothSocket | None = None) -> None:
        """Send a packet to all directly connected nodes, except the node it came from.

        Args:
            packet: The packet to send.
            sender_sock: The socket the packet was received from, if any.
        """
        for sock in self.clients.get_client_sockets():
            if sock != sender_sock:
                self.send(sock, packet)

    def find_mpr_nodes(self) -> list[str]:
        """Find the multipoint relay (MPR) nodes: a subset of the neighbours that reaches all 2-hop neighbours.

        First every neighbour that is the only route to some 2-hop neighbour is selected. Then, until all 2-hop
        neighbours are covered, the neighbour that reaches the most uncovered 2-hop neighbours is added.

        Returns:
            The mac addresses of the MPR nodes.
        """
        hop2_neighbours = {node for node, distance in nx.single_source_shortest_path_length(self.graph, self.mac, cutoff=2).items()
                           if distance == 2}
        neighbourhood = set(self.graph.neighbors(self.mac))
        uncovered = set(hop2_neighbours)
        mpr_nodes: list[str] = []

        # 2-hop neighbours that are reachable through only one neighbour make that neighbour an MPR node.
        for node in hop2_neighbours:
            relays = neighbourhood & set(self.graph.neighbors(node))
            if len(relays) == 1:
                relay = relays.pop()
                if relay not in mpr_nodes:
                    mpr_nodes.append(relay)
                    uncovered -= set(self.graph.neighbors(relay))

        candidates = neighbourhood - set(mpr_nodes)
        while uncovered:
            relay = max(candidates, key=lambda candidate: len(set(self.graph.neighbors(candidate)) & uncovered))
            mpr_nodes.append(relay)
            uncovered -= set(self.graph.neighbors(relay))
            candidates.remove(relay)

        return mpr_nodes

    def send_optimized_broadcast(self, packet: bytes, sender_sock: BluetoothSocket | None = None) -> None:
        """Send a broadcast that only the MPR nodes forward.

        MPR nodes receive the packet with the forward field set to 1, the other neighbours with the field set to 0.
        While this node is still connecting, its topology is incomplete and some nodes could wrongly be treated as
        non-MPR nodes, so a normal broadcast is used instead.

        Args:
            packet: The packet to send.
            sender_sock: The socket the packet was received from, if any.
        """
        msg_type, sender_mac, dest_mac, msg_sequence, forward, message = message_decode(packet)
        logging.info("Optimized processing of broadcast of type: %s", msg_type)

        if self.connecting:
            logging.info("Still connecting so sending normal broadcast to only neighbor.")
            self.send_normal_broadcast(packet, sender_sock)
            return

        if forward == 0:
            logging.info("Not forwarding")
            return

        logging.info("Forwarding.")
        noforward_packet = message_encode(msg_type, msg_sequence, sender_mac, message, dest_mac, forward=0)

        with self.graph_lock:
            mpr_nodes = self.find_mpr_nodes()

        neighbourhood = [client.mac for client in self.clients.get_connected_clients()]
        noforward_nodes = [mac for mac in neighbourhood if mac not in mpr_nodes]
        logging.info("MPR_NODES: %s NO_FORWARD_NODES: %s", mpr_nodes, noforward_nodes)

        for macs, node_packet in ((mpr_nodes, packet), (noforward_nodes, noforward_packet)):
            for mac in macs:
                client = self.clients.get_client_by_mac(mac)
                # The originator and the node the packet came from already have it.
                if client is None or client.socket is None or mac == sender_mac.upper() or client.socket == sender_sock:
                    continue
                self.send(client.socket, node_packet)

    def send_broadcast_message(self, data: bytes) -> None:
        """Broadcast a chat message to the network; used by the handler.

        Args:
            data: The chat message.
        """
        packet = message_encode(NetworkTypes.BROADCAST_MESSAGE, self.new_sequence_nr(), self.mac, data)
        self.send_broadcast(packet)

    def send_direct(self, dest_mac: str, data: bytes) -> None:
        """Send a chat message to one node, directly if it is connected and routed otherwise.

        Args:
            dest_mac: The mac address of the receiver.
            data: The chat message.
        """
        packet = message_encode(NetworkTypes.DIRECT_MESSAGE, self.new_sequence_nr(), self.mac, data, dest_mac=dest_mac)

        client = self.clients.get_client_by_mac(dest_mac)
        if client is not None and client.socket is not None:
            self.send(client.socket, packet)
            return

        if self.route_direct(self.mac, dest_mac, packet) is False:
            logging.debug("No route")

    def route_direct(self, sender_address: str, dest_address: str, packet: bytes, sender_sock: BluetoothSocket | None = None) -> bool | None:
        """Route a direct message with the selected routing algorithm.

        Args:
            sender_address: The mac address of the sender.
            dest_address: The mac address of the destination.
            packet: The packet of the message.
            sender_sock: The socket the packet was received from, if any.

        Returns:
            False if this node sent the message and there is no route, None otherwise.
        """
        if self.routing_method == RoutingMethod.broadcast:
            logging.info("Broadcasting direct message...")
            self.send_broadcast(packet, sender_sock)
            return None

        logging.info("Routing packet from %s to %s", sender_address, dest_address)
        # Only look the route up under the lock: a send can register a disconnect, which takes the lock itself.
        next_hop_mac = self.next_hop(dest_address)
        if next_hop_mac is not None:
            logging.info("Next hop: %s", next_hop_mac)
            self.send(self.clients.get_client_by_mac(next_hop_mac).socket, packet)
            return None

        logging.info("No route is possible, returning a no route packet.")
        if sender_address == self.mac:
            return False

        next_hop_mac = self.next_hop(sender_address)
        if next_hop_mac is None:
            logging.info("No route back to the sender either.")
            return None
        no_route_packet = message_encode(NetworkTypes.NO_ROUTE, self.new_sequence_nr(), self.mac, b"", dest_mac=sender_address)
        self.send(self.clients.get_client_by_mac(next_hop_mac).socket, no_route_packet)
        return None

    def next_hop(self, dest_address: str) -> str | None:
        """Return the neighbour on a shortest path to a node.

        Args:
            dest_address: The mac address of the node.

        Returns:
            The mac address of the neighbour, or None if the node is unreachable.
        """
        with self.graph_lock:
            if not (self.graph.has_node(self.mac) and self.graph.has_node(dest_address)) or not nx.has_path(self.graph, self.mac, dest_address):
                return None
            # The first node on the path is this node itself; the next hop is the second.
            return nx.shortest_path(self.graph, self.mac, dest_address)[1]

    def handle_join_response(self, sender_sock: BluetoothSocket, sender_mac: str, data: bytes) -> None:
        """Handle the answer to a join request.

        An empty payload means the request was denied and the connection is dropped. Otherwise the payload lists the
        mac addresses of the network, which are added to the known nodes.

        Args:
            sender_sock: The socket of the entry node.
            sender_mac: The mac address of the entry node.
            data: The payload: empty, or a JSON list of mac addresses.
        """
        logging.info("Received login request response from %s.", sender_mac)

        if not data:
            logging.info("Join request denied, removing client data.")
            client = self.clients.get_client_by_mac(sender_mac)
            if client is not None:
                self.clients.remove_client(client)
            return

        network_macs = json.loads(data.decode())
        logging.info("Received JOIN RESPONSE with network: %s", network_macs)
        for mac in network_macs:
            self.clients.add_client(Client(mac, None))
        self.clients.add_client(Client(sender_mac, sender_sock))
        self.queue.put((NetworkTypes.JOIN_INFO, ("BlueNode", sender_mac)))

    def handle_join_request(self, sender_mac: str) -> None:
        """Accept or deny a node that wants to join the network.

        A denied node gets an empty response. An accepted node gets the mac addresses of the network, and the rest of
        the network is told about the new node.

        Args:
            sender_mac: The mac address of the joining node.
        """
        client = self.clients.get_client_by_mac(sender_mac)

        if self.clients.get_client_amount() >= MAX_NETWORK_SIZE:
            packet = message_encode(NetworkTypes.NETWORK_JOIN_RESPONSE, self.new_sequence_nr(), self.mac, b"")
            logging.debug("Sending join denied packet to [%s]", sender_mac)
            # Send before removing the client: send() looks the client up for its statistics.
            self.send(client.socket, packet)
            self.clients.remove_client(client)
            return

        network_macs = [known.mac for known in self.clients.get_clients() if known.mac != sender_mac.upper()]

        if self.topology_detection_method == TopologyDetectionMethod.on_change:
            with self.graph_lock:
                self.graph.add_edge(self.mac, sender_mac)
        logging.debug("Network for joining node: %s", network_macs)

        packet = message_encode(NetworkTypes.NETWORK_JOIN_RESPONSE, self.new_sequence_nr(), self.mac, json.dumps(network_macs).encode())
        logging.debug("Sending JOIN_RESPONSE (allowed) to %s", sender_mac)
        self.send(client.socket, packet)

        logging.info("Sending ANNOUNCE_NODE for newly connected node: %s", client.mac)
        packet = message_encode(NetworkTypes.ANNOUNCE_NODE, self.new_sequence_nr(), self.mac, client.mac.encode())
        self.send_broadcast(packet)

        if self.topology_detection_method == TopologyDetectionMethod.on_change:
            logging.debug("Sending topology to joining node.")
            self.share_topology(NetworkTypes.SEND_TOP_TO_JOINING_NODE, client.socket)

        logging.debug("A new client joined this node. Connected clients: %s Topology: %s",
                      [x.mac for x in self.clients.get_connected_clients()], self.graph.edges())

    def handle_announce_node(self, sender_sock: BluetoothSocket, packet: bytes, data: bytes) -> None:
        """Register a node that joined the network elsewhere and pass the announcement on.

        Args:
            sender_sock: The socket the announcement came from.
            packet: The announcement packet.
            data: The mac address of the new node.
        """
        mac_address = data.decode()
        logging.info("ANNOUNCE_NODE for %s. Clients in network: %s", mac_address, self.clients.get_client_macs())
        if mac_address not in self.clients.get_client_macs() and mac_address != self.mac:
            logging.info("Added node")
            self.clients.add_client(Client(mac_address, None))

        logging.info("Sending ANNOUNCE_NODE to %s", [sock.getsockname() for sock in self.clients.get_client_sockets() if sock != sender_sock])
        self.send_broadcast(packet, sender_sock)

    def handle_broadcast(self, sender_sock: BluetoothSocket, packet: bytes, sender_mac: str, message: bytes) -> None:
        """Pass a broadcast message on and give it to the handler.

        Args:
            sender_sock: The socket the message came from.
            packet: The packet of the message.
            sender_mac: The mac address of the sender.
            message: The chat message.
        """
        logging.info("Received broadcast message from [%s]", sender_mac)
        self.send_broadcast(packet, sender_sock)
        self.queue.put((NetworkTypes.BROADCAST_MESSAGE, (sender_mac, message)))

    def handle_direct(self, sender_sock: BluetoothSocket, packet: bytes, sender_mac: str, dest_mac: str, message: bytes) -> None:
        """Give a direct message to the handler if it is for this node, and route it on otherwise.

        Args:
            sender_sock: The socket the message came from.
            packet: The packet of the message.
            sender_mac: The mac address of the sender.
            dest_mac: The mac address of the destination.
            message: The chat message.
        """
        if dest_mac == self.mac:
            logging.info("Message for myself")
            self.queue.put((NetworkTypes.DIRECT_MESSAGE, (sender_mac, message)))
        else:
            logging.info("Routing")
            self.route_direct(sender_mac, dest_mac, packet, sender_sock)

    def handle_exist(self, sender_sock: BluetoothSocket, packet: bytes, sender_mac: str) -> None:
        """Record that a node is alive and pass its heartbeat on.

        Args:
            sender_sock: The socket the heartbeat came from.
            packet: The heartbeat packet.
            sender_mac: The mac address of the node.
        """
        self.heartbeat_network[sender_mac] = datetime.now()
        self.send_broadcast(packet, sender_sock)

    def handle_message(self, sock: BluetoothSocket, packet: bytes) -> None:
        """Handle a received packet according to its message type.

        Args:
            sock: The socket the packet came from.
            packet: The packet.
        """
        msg_type, sender_mac, dest_mac, msg_sequence, _, data = message_decode(packet)
        logging.info("Received msg with type: %s", msg_type)
        sender_mac = sender_mac.upper()
        dest_mac = dest_mac.upper()

        if sender_mac == self.mac:
            return

        client = self.clients.get_client_by_mac(sender_mac)
        if client is None:
            logging.debug("Message received from unknown sender [%s]", sender_mac)
            return

        if msg_type != NetworkTypes.NETWORK_JOIN_RESPONSE and not client.check_valid_message_id(msg_sequence):
            return

        if msg_type == NetworkTypes.NETWORK_JOIN_RESPONSE:
            self.handle_join_response(sock, sender_mac, data)

        elif msg_type == NetworkTypes.NETWORK_JOIN_REQUEST:
            self.handle_join_request(sender_mac)

        elif msg_type == NetworkTypes.ANNOUNCE_NODE:
            self.handle_announce_node(sock, packet, data)

        elif msg_type == NetworkTypes.BROADCAST_MESSAGE:
            self.handle_broadcast(sock, packet, sender_mac, data)

        elif msg_type == NetworkTypes.DIRECT_MESSAGE:
            logging.debug("Received direct message from %s", sender_mac)
            self.handle_direct(sock, packet, sender_mac, dest_mac, data)

        elif msg_type == NetworkTypes.EXIST:
            self.handle_exist(sock, packet, sender_mac)

        elif msg_type == NetworkTypes.SEND_TOP_TO_JOINING_NODE:
            logging.info("Sending topology to joining node...")
            self.handle_topology_change(decode_topology(data))
            self.share_topology(NetworkTypes.SEND_TOP_TO_JOINED_NODE, client.socket)

        elif msg_type == NetworkTypes.SEND_TOP_TO_JOINED_NODE:
            logging.info("Received topology from joined node, share TOP_UPDATE")
            self.handle_topology_change(decode_topology(data))
            self.connecting = False
            self.share_topology(NetworkTypes.TOP_UPDATE)

        elif msg_type == NetworkTypes.TOP_UPDATE:
            self.handle_topology_change(decode_topology(data))
            self.send_broadcast(packet, client.socket)

        elif msg_type == NetworkTypes.NODE_DISCONNECTED:
            disconnected_mac = data.decode()
            with self.graph_lock:
                if self.graph.has_node(disconnected_mac):
                    self.graph.remove_node(disconnected_mac)
                    disconnected = self.clients.get_client_by_mac(disconnected_mac)
                    if disconnected is not None:
                        self.clients.remove_client(disconnected)
            logging.debug("Topology: %s", self.graph.edges())
            self.send_broadcast(packet, client.socket)

        elif msg_type == NetworkTypes.NO_ROUTE:
            logging.debug("Earlier sent direct message couldn't reach destination.")

    def handle_clients(self) -> None:
        """Read the sockets of all connected nodes forever and handle the received messages."""
        logging.info("Waiting for incoming data...")
        while True:
            to_be_read, _, _ = select.select(self.clients.get_client_sockets(), [], [], SELECT_TIMEOUT_SECONDS)
            for sock in to_be_read:
                self.status = "processing"
                for packet in self.recv(sock):
                    self.handle_message(sock, packet)

            self.status = "idle"

    def handle_topology_change(self, topology: nx.Graph) -> None:
        """Merge a received topology into the local topology and register all its nodes as clients.

        Args:
            topology: The received topology.
        """
        with self.graph_lock:
            self.graph = nx.compose(self.graph, topology)
            for node in self.graph.nodes():
                self.clients.add_client(Client(node, None))
        logging.debug("Topology: %s", self.graph.edges())
        logging.debug("Directly connected nodes: %s", [x.mac for x in self.clients.get_connected_clients()])

    def share_topology(self, network_type: NetworkTypes, sock: BluetoothSocket | None = None) -> None:
        """Send the local topology to one socket, or broadcast it.

        Args:
            network_type: The type of the packet.
            sock: The single destination, or None to broadcast.
        """
        with self.graph_lock:
            packet = message_encode(network_type, self.new_sequence_nr(), self.mac, encode_topology(self.graph))

        if sock is None:
            self.send_broadcast(packet)
        else:
            self.send(sock, packet)

    def send_packet(self, network_type: NetworkTypes, sock: BluetoothSocket | None = None, data: bytes = b"",
                    skip_sock: BluetoothSocket | None = None) -> None:
        """Send a packet to one socket, or broadcast it.

        Args:
            network_type: The type of the packet.
            sock: The single destination, or None to broadcast.
            data: The payload.
            skip_sock: When broadcasting, a socket that should not receive the packet.
        """
        packet = message_encode(network_type, self.new_sequence_nr(), self.mac, data)

        if sock is None:
            self.send_broadcast(packet, skip_sock)
        else:
            self.send(sock, packet)

    def new_sequence_nr(self) -> int:
        """Return the next sequence number, wrapping around at the largest number the header can hold."""
        self.sequence_number = 0 if self.sequence_number >= MAX_SEQUENCE_NUMBER else self.sequence_number + 1
        return self.sequence_number
