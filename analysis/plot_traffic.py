"""
Plot the network traffic logged by the monitor; not needed to run the application.

Usage (from the repository root):
    python analysis/plot_traffic.py               # compare on change with heartbeat
    python analysis/plot_traffic.py show 0|1      # plot the traffic of on change (0) or heartbeat (1)
"""

from __future__ import annotations

import sys
from os import listdir
from os.path import isfile, join

import matplotlib as mpl
import matplotlib.pyplot as plt
import numpy as np
from scipy.optimize import curve_fit

ON_CHANGE_DIRECTORY = "logs/MON1_ARG1/"
HEARTBEAT_DIRECTORY = "logs/data_1/"
FIGURE_DIRECTORY = "documents/figures/"
# Number of time steps that are searched for the moment a node connects.
CONNECTION_SEARCH_STEPS = 800
# Number of time steps that make up the startup phase of a connection.
STARTUP_STEPS = 20
# The log interval of the monitor in seconds.
LOG_INTERVAL_SECONDS = 0.15
NODE_COUNTS = np.arange(2, 32)


def fill_array(xs: np.ndarray, ys: np.ndarray) -> tuple[np.ndarray, list[float]]:
    """Make a time series start at time step 0 and fill the time steps that are missing from it.

    Missing time steps before the first measurement get the value 0, gaps get the average of their neighbours.

    Args:
        xs: The time steps of the measurements.
        ys: The measurements.

    Returns:
        The time steps 0, 1, 2, ... and the measurements at those time steps.
    """
    lowest_index = xs[0]
    filled_xs = np.concatenate((np.arange(lowest_index), xs), axis=None)
    filled_ys = np.concatenate((np.zeros(lowest_index), ys), axis=None)
    gaps = []

    for i in range(lowest_index, len(filled_xs) - 1):
        if filled_xs[i] < filled_xs[i + 1] - 1:
            gaps.append((i, (filled_ys[i + 1] + filled_ys[i]) // 2))

    values = list(filled_ys)
    for i, value in reversed(gaps):
        values.insert(i, value)
    return np.arange(len(values)), values


def calc_connection_idx(data_arrays: list[tuple[np.ndarray, list[float]]]) -> list[int]:
    """Find the time steps at which the nodes started sending, plus a margin, and an end marker.

    Args:
        data_arrays: The time series of every node.

    Returns:
        The time steps, in the order in which the nodes started sending.
    """
    running_idx = []
    indices = []
    for idx in range(CONNECTION_SEARCH_STEPS):
        for data_idx, data in enumerate(data_arrays):
            if data[1][idx] != 0 and data_idx not in running_idx:
                indices.append(idx + 10)
                running_idx.append(data_idx)
    indices.append(indices[-1] + 50)
    return indices


def calc_total_data(lowest_length: int, data_arrays: list[tuple[np.ndarray, list[float]]]) -> list[float]:
    """Sum the time series of all nodes.

    Args:
        lowest_length: The length of the shortest time series.
        data_arrays: The time series of every node.

    Returns:
        The total per time step.
    """
    return [sum(data[1][idx] for data in data_arrays) for idx in range(lowest_length)]


def calc_usage(total_data: list[float], indices: list[int], heartbeat_on: bool) -> list[float]:
    """Compute the usage per number of connected nodes.

    For heartbeat this is the bytes per second between two connections, after the startup phase. For on change it
    is the number of bytes sent because of each new connection.

    Args:
        total_data: The total bytes per time step.
        indices: The time steps at which the nodes connected.
        heartbeat_on: Whether the data was measured with the heartbeat algorithm.

    Returns:
        The usage per connection.
    """
    usage_list = []
    previous = 0
    for idx in range(len(indices) - 1):
        if heartbeat_on:
            steps = indices[idx + 1] - indices[idx] - STARTUP_STEPS
            data = total_data[indices[idx + 1] - STARTUP_STEPS] - total_data[indices[idx]]
            usage_list.append(data / steps / LOG_INTERVAL_SECONDS)
        else:
            data = total_data[indices[idx]]
            usage_list.append(data - previous)
        previous = data

    return usage_list


def exponential_func(x: np.ndarray, a: float, b: float, c: float) -> np.ndarray:
    """Return a * exp(-b * x) + c."""
    return a * np.exp(-b * x) + c


def fit_usage(usage: list[float], maxfev: int = 0) -> np.ndarray:
    """Fit an exponential function to the usage per connection and evaluate it for NODE_COUNTS.

    Args:
        usage: The usage per connection, starting at 2 connected nodes.
        maxfev: The maximum number of function evaluations of the fit; 0 for the scipy default.

    Returns:
        The fitted usage for every number of nodes in NODE_COUNTS.
    """
    xs = np.arange(len(usage)) + 2
    popt, _ = curve_fit(exponential_func, xs, usage, p0=(1, 1e-6, 1), maxfev=maxfev)
    return exponential_func(NODE_COUNTS, *popt)


def load_logs(directory: str) -> dict[str, np.ndarray]:
    """Load the monitor logs of all nodes in a directory, with the time steps relative to the earliest log.

    Args:
        directory: The directory with the data_*.txt logs.

    Returns:
        The log of every node: rows of time step, sent, received and total bytes.
    """
    files = [f for f in listdir(directory) if isfile(join(directory, f)) and "data_" in f]
    all_data = {file: np.genfromtxt(directory + file, delimiter=" ", dtype=int) for file in files}

    lowest_index = min(data[0, 0] for data in all_data.values())
    for data in all_data.values():
        data[:, 0] -= lowest_index
    return all_data


def to_time_series(all_data: dict[str, np.ndarray]) -> tuple[list[tuple[np.ndarray, list[float]]], int]:
    """Turn the logs into complete time series of the bytes sent.

    Args:
        all_data: The log of every node.

    Returns:
        The time series of every node and the length of the shortest one.
    """
    data_arrays = [fill_array(data[:, 0], data[:, 1]) for data in all_data.values()]
    lowest_length = min(len(xs) for xs, _ in data_arrays)
    return data_arrays, lowest_length


def show_result(directory: str, heartbeat_on: bool) -> None:
    """Plot the bytes sent per node and in total, and the fitted usage per connected node.

    Args:
        directory: The directory with the logs.
        heartbeat_on: Whether the logs were made with the heartbeat algorithm.
    """
    all_data = load_logs(directory)
    cmap = mpl.cm.rainbow
    len_plot = 800 if heartbeat_on else 1000

    for idx, (file, data) in enumerate(all_data.items()):
        plt.plot(data[:len_plot, 0], data[:len_plot, 1], c=cmap(idx / float(len(all_data))), label=file)

    data_arrays, lowest_length = to_time_series(all_data)
    indices = calc_connection_idx(data_arrays)[1:]
    total_data = calc_total_data(lowest_length, data_arrays)
    usage = calc_usage(total_data, indices, heartbeat_on)

    plt.plot(np.arange(len(total_data))[:len_plot], total_data[:len_plot], label="Total bytes send")
    plt.xlabel("Timestamp")
    plt.ylabel("Total bytes sent")
    plt.title("Total bytes usage per node over time.")
    plt.legend()
    plt.savefig(FIGURE_DIRECTORY + ("heartbeat_total" if heartbeat_on else "onchange_total"), bbox_inches="tight")
    plt.show()

    plt.figure()
    xs = np.arange(len(usage)) + 2
    plt.plot(xs, usage, "o", label="actual data")
    plt.plot(NODE_COUNTS, fit_usage(usage), label="fit")
    plt.legend()
    plt.xlabel("Total connected nodes")
    if heartbeat_on:
        plt.title("Exponent fit on byte/s usage per connected node for heartbeat")
        plt.ylabel("Bytes per second")
        plt.savefig(FIGURE_DIRECTORY + "heartbeat_fit", bbox_inches="tight")
    else:
        plt.title("Exponent fit on bytes usage per node connection for on change")
        plt.ylabel("Bytes sent")
        plt.savefig(FIGURE_DIRECTORY + "onchange_fit_2", bbox_inches="tight")
    plt.show()


def compare_alg() -> None:
    """Plot how long heartbeat runs before its traffic exceeds the traffic of on change, per number of nodes."""
    usages = []

    for heartbeat_on, directory in ((False, ON_CHANGE_DIRECTORY), (True, HEARTBEAT_DIRECTORY)):
        data_arrays, lowest_length = to_time_series(load_logs(directory))
        indices = calc_connection_idx(data_arrays)[1:]
        total_data = calc_total_data(lowest_length, data_arrays)
        usages.append(fit_usage(calc_usage(total_data, indices, heartbeat_on)))

        if heartbeat_on:
            # The bytes heartbeat sends when a node connects are not part of its periodic traffic.
            startup_heartbeat = fit_usage(calc_usage(total_data, indices, False), maxfev=2000)
            usages[0] = usages[0] - startup_heartbeat

    plt.figure(figsize=(10, 6))
    plt.plot(np.arange(len(usages[0])) + 2, usages[0] / usages[1])
    plt.xlabel("Total connected nodes")
    plt.ylabel("Seconds needed for heartbeat traffic to surpass total bytes of on change")
    plt.title("Time needed for on change to surpass heartbeat performance per node")
    plt.tight_layout()
    plt.savefig(FIGURE_DIRECTORY + "compared", bbox_inches="tight")
    plt.show()


def main() -> None:
    """Make the plot that the command line asks for."""
    if len(sys.argv) > 1 and sys.argv[1] == "show":
        heartbeat_on = len(sys.argv) > 2 and sys.argv[2] == "1"
        show_result(HEARTBEAT_DIRECTORY if heartbeat_on else ON_CHANGE_DIRECTORY, heartbeat_on)
    else:
        compare_alg()


if __name__ == "__main__":
    main()
