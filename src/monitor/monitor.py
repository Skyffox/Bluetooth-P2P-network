"""
Sends the statistics of this node as JSON packets to the AdHoc Monitor Tool and logs them to a file.
"""

from __future__ import annotations

import json
import os
import socket
import time
from typing import Any

import psutil

from src.bluetooth_node.blue_node import BlueNode

# Interval between two measurements.
TIMEOUT_MILLISECONDS = 150
# Number of measurements kept per chart.
CHART_LENGTH = 10


def time_millis() -> int:
    """Return the current Unix time in milliseconds."""
    return int(time.time() * 1000)


class Monitor:
    """Periodically logs the traffic of the node and sends its statistics to the monitor tool."""

    def __init__(self, monitor_ip: str, monitor_port: int, mac: str, blue_node: BlueNode) -> None:
        """Create the monitor.

        Args:
            monitor_ip: The IP address of the monitor tool.
            monitor_port: The UDP port of the monitor tool.
            mac: The mac address of this node.
            blue_node: The node to monitor.
        """
        self.monitor_addr = (monitor_ip, monitor_port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

        self.mac = mac
        self.blue_node = blue_node

        self.running = True

        self.status = None
        self.previously_total_sent = 0
        self.previously_total_received = 0

        self.timeout = TIMEOUT_MILLISECONDS

        # Measurements per timestamp in milliseconds, for the charts of the monitor tool.
        self.sent_chart: dict[int, float] = {}
        self.recv_chart: dict[int, float] = {}
        self.total_chart: dict[int, float] = {}

        self.cpu_usage_chart: dict[int, float] = {}
        self.total_cpu_usage_chart: dict[int, float] = {}

        self.process = psutil.Process(os.getpid())
        self.log_file = open(f"logs/data_{self.mac.replace(':', '')}.txt", "w", encoding="utf-8")  # pylint: disable=consider-using-with

    def run(self) -> None:
        """Log and send the statistics every TIMEOUT_MILLISECONDS until running is set to False."""
        try:
            while self.running:
                self.log_data()
                self.send_data()
                time.sleep(self.timeout / 1000)
        finally:
            self.log_file.close()

    def log_data(self) -> None:
        """Write the time step and the total sent, received and transferred bytes to the log file."""
        sent = self.blue_node.total_sent_bytes
        received = self.blue_node.total_received_bytes
        time_step = round(time_millis() / self.timeout)
        self.log_file.write(f"{time_step} {sent} {received} {sent + received}\n")

    def send_data(self) -> None:
        """Send the statistics of this node as a JSON packet to the monitor tool."""
        millis = time_millis()

        self.recv_chart[millis] = (self.blue_node.total_received_bytes - self.previously_total_received) / self.timeout
        self.sent_chart[millis] = (self.blue_node.total_sent_bytes - self.previously_total_sent) / self.timeout
        self.total_chart[millis] = self.recv_chart[millis] + self.sent_chart[millis]
        self.total_cpu_usage_chart[millis] = psutil.cpu_percent()
        self.cpu_usage_chart[millis] = self.process.cpu_percent() / psutil.cpu_count()

        charts = (self.recv_chart, self.sent_chart, self.total_chart, self.cpu_usage_chart, self.total_cpu_usage_chart)
        if len(self.recv_chart) > CHART_LENGTH:
            for chart in charts:
                del chart[min(chart)]

        neighbours = [
            {"address": client.mac.upper(), "bytesSend": client.bytes_sent, "bytesReceived": client.bytes_received, "dataSend": ""}
            for client in self.blue_node.clients.get_connected_clients()
        ]

        data: dict[str, Any] = {
            "address": self.mac.upper(),
            "status": self.blue_node.status,
            "timeStamp": millis,
            "ioTotalChart": self.total_chart,
            "ioRecvChart": self.recv_chart,
            "ioSendChart": self.sent_chart,
            # The monitor tool expects a speed chart; this node has no speed measurement, so it shows the CPU usage.
            "speedChart": self.cpu_usage_chart,
            "cpuUsageChart": self.cpu_usage_chart,
            "cpuTotalUsageChart": self.total_cpu_usage_chart,
            "neighbours": neighbours,
            "customValues": "",
        }

        json_data = json.dumps({"type": "data", "node": data})
        self.sock.sendto(json_data.encode("utf-8"), self.monitor_addr)

        self.previously_total_sent = self.blue_node.total_sent_bytes
        self.previously_total_received = self.blue_node.total_received_bytes
