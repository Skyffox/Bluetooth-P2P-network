"""
Start the chat application: the Bluetooth node, the handler, the optional monitor and the GUI.

Usage: python run.py MON ARG [SIM], see src/options.py for the meaning of the arguments.
"""

from __future__ import annotations

import logging
import os
import signal
import sys
import threading
import time
from queue import Queue
from typing import Any

from src.bluetooth_node.blue_node import BlueNode
from src.GUI.gui import MainWindow
from src.handler.handler import Handler
from src.monitor.monitor import Monitor
from src.options import USAGE, Args

SETTINGS_FILE = "settings.cfg"
LOG_FILE = "logs/error.log"
DIRECTORIES = ["logs", "data"]
# Time the monitor gets to finish writing its log file on shutdown.
MONITOR_SHUTDOWN_SECONDS = 1


def read_key_val_file(name: str) -> dict[str, str]:
    """Read a file of key=value lines.

    Args:
        name: The path of the file.

    Returns:
        The values per key, as strings.
    """
    settings = {}
    with open(name, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if line:
                key, _, value = line.partition("=")
                settings[key] = value
    return settings


def setup_dirs() -> None:
    """Create the directories for the logs and the transferred files."""
    for directory in DIRECTORIES:
        os.makedirs(directory, exist_ok=True)


def setup_logging() -> None:
    """Log to LOG_FILE and to the console."""
    logging.basicConfig(
        level=logging.DEBUG,
        format="%(asctime)s [%(threadName)-12.12s] [%(levelname)-5.5s]  %(message)s",
        handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
    )


def start_thread(target: Any, name: str) -> None:
    """Run a function in a daemon thread, which stops when the application stops."""
    threading.Thread(target=target, name=name, daemon=True).start()


def main() -> None:
    """Start all parts of the application and run the GUI until it is closed."""
    setup_dirs()
    setup_logging()

    settings = read_key_val_file(SETTINGS_FILE)
    logging.debug("sys.argv: %s", sys.argv)

    if len(sys.argv) == 4:
        # In a simulation the first device in SIM is this node: mac-name-port.
        mac, _, port = sys.argv[Args.simulation].split("+")[0].split("-")
        title = f"{mac} at {port}"
        settings["baddr"] = mac
    else:
        title = "A simple chat"

    logging.info("Settings: %s", settings)

    run_monitoring = bool(int(settings["monitoring"])) or bool(int(sys.argv[Args.monitoring]))

    # Queues between the node, the handler and the GUI.
    data_queue: Queue = Queue()
    input_gui_queue: Queue = Queue()
    output_gui_queue: Queue = Queue()

    node = BlueNode(settings["server_uuid"], data_queue, settings["baddr"])
    window = MainWindow(input_gui_queue, output_gui_queue, title)
    handler = Handler(data_queue, input_gui_queue, output_gui_queue, node, settings["baddr"])

    start_thread(node.run, "BlueNode")
    logging.info("Started BlueNode")

    start_thread(handler.run, "Handler")
    logging.info("Starting Handler Queue")

    monitor = None
    if run_monitoring:
        monitor = Monitor(settings["monitoring_ip"], int(settings["monitoring_port"]), settings["baddr"], node)
        start_thread(monitor.run, "Monitor")

    def close_gracefully(signal_number: int, frame: Any) -> None:  # pylint: disable=unused-argument
        """Stop the monitor, give it time to write its log file and exit."""
        if monitor is not None:
            monitor.running = False
            time.sleep(MONITOR_SHUTDOWN_SECONDS)
        sys.exit()

    signal.signal(signal.SIGTERM, close_gracefully)

    logging.info("Starting GUI")
    window.run()

    if monitor is not None:
        monitor.running = False


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(USAGE)
    else:
        main()
