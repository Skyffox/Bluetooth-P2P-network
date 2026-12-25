"""
Plot the measured round trip times per number of hops; not needed to run the application.

Usage (from the repository root): python analysis/plot_latency.py
"""

from __future__ import annotations

import matplotlib.pyplot as plt
import numpy as np
from scipy.optimize import curve_fit

RTT_LOGS = ["logs/ping_rtt.txt", "logs/ping_rtt_2hop.txt", "logs/ping_rtt_3hop.txt"]
HOPS = [1, 2, 3]
FIGURE_DIRECTORY = "documents/figures/"


def lin_func(x: np.ndarray, a: float, b: float) -> np.ndarray:
    """Return a * x + b."""
    return x * a + b


def main() -> None:
    """Plot the mean and standard deviation of the round trip time per number of hops, and a linear extrapolation."""
    data = [np.genfromtxt(log) for log in RTT_LOGS]
    stats = np.array([[sum(d) / len(d), np.std(d)] for d in data])

    plt.errorbar(HOPS, stats[:, 0], stats[:, 1], linestyle="None", marker="o", ecolor="r")
    plt.title("Round trip time versus amount of hops")
    plt.xlabel("Amount of hops")
    plt.ylabel("RTT (ms)")
    plt.xticks(HOPS)
    plt.savefig(FIGURE_DIRECTORY + "latency", bbox_inches="tight")
    plt.show()

    plt.figure()
    hops = np.arange(1, 10)
    mean_fit, _ = curve_fit(lin_func, HOPS, stats[:, 0])
    deviation_fit, _ = curve_fit(lin_func, HOPS, stats[:, 1])

    plt.errorbar(hops, lin_func(hops, *mean_fit), lin_func(hops, *deviation_fit), linestyle="None", marker="o", ecolor="r")
    plt.title("Fit on round trip time versus amount of hops")
    plt.xlabel("Amount of hops")
    plt.ylabel("RTT (ms)")
    plt.savefig(FIGURE_DIRECTORY + "latency_fit", bbox_inches="tight")
    plt.show()


if __name__ == "__main__":
    main()
