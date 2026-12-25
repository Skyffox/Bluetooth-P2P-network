# Bluetooth-P2P-network
A peer-to-peer chat application over Bluetooth: every node connects to nodes in reach, and messages are broadcast or
routed through the network. The application compares algorithms for topology detection, broadcasting and routing.

Contributors: Duncan Kampert, Joey Lai, Ruben Stap and Julius Wagt

## Requirements
- Linux with BlueZ and `apt-get` (Debian, Ubuntu or Raspberry Pi OS) and a Bluetooth adapter.
- `make`, `bash` and `sudo` rights.
- Python 3.7 or newer.

Windows and macOS are not supported: the setup configures BlueZ through `systemd`, and PyBluez needs the Linux Bluetooth
stack. The simulation (see [Run](#run)) also depends on the environment and `settings.cfg` that `make setup` creates.
[WSL](https://learn.microsoft.com/windows/wsl/install) is untested and normally cannot reach the computer's Bluetooth
adapter, so use a Linux machine or a Raspberry Pi instead.

## Setup
To initialise the environment and download all required packages:

```
make setup
```

`make setup` uses `sudo` to install `virtualenv` and `libbluetooth-dev` and to start the Bluetooth service in
compatibility mode (`bluetoothd -C`), which allows Python to use your Bluetooth adapter. It then asks which Bluetooth
adapter to use and writes the settings to `settings.cfg`.

## Run
```
MON VALUE	MEANING
0		monitor off
1		monitor on

ARG VALUE	TOP DETECTION	BROADCAST		ROUTING
0		heartbeat	normal broadcast	broadcast
1		on change	normal broadcast	direct
2		on change	optimized broadcast	direct
3		on change	optimized broadcast	broadcast
```

To run this application normally:

```
make run MON={} ARG={}
```

To run the application in a simulation that uses TCP sockets instead of Bluetooth:

```
make run-gui-simulation MON={} ARG={}
```

MON specifies whether or not to send data to the monitor and log data. ARG specifies which algorithms to use for
communication.

## Chat commands
| Command | Effect |
| --- | --- |
| `!direct <name or mac> <message>`, `!pm ...` | Send a private message |
| `!list` | List all nodes in the network |
| `!l` | List the directly connected nodes |
| `!upload <name or mac> <file>` | Send a file from `data/`; the receiver finds it in its own `data/` |
| `!ping <name or mac>` | Measure the round trip time |

Any other line is sent to everyone.

## Project layout
```
run.py                      Starts the node, the handler, the monitor and the GUI
src/
    options.py              Command line options and the algorithms per ARG value
    bluetooth_node/         The network node, its clients and the TCP simulation of Bluetooth sockets
    handler/                Connects the GUI to the network node
    GUI/                    The chat window
    monitor/                Sends statistics to the AdHoc Monitor Tool and logs them
    packets/                Binary encoding of the messages
    simulator/              Graph editor that starts a simulated network
        resources/          Toolbar icons of the graph editor
analysis/                   Plots the measurements in logs/ (needs numpy, scipy and matplotlib)
    plot_traffic.py         Network traffic of heartbeat versus on change topology detection
    plot_latency.py         Round trip time per number of hops
documents/                  Paper, poster and figures
logs/                       Measurements
    MON1_ARG1/              Monitor logs with on change topology detection
    data_*.txt              Monitor logs of other runs, not used by analysis/
    ping_rtt*.txt           Round trip times over 1, 2 and 3 hops

The heartbeat logs that `plot_traffic.py` reads from `logs/data_1/` are not part of this repository, so only
`python analysis/plot_traffic.py show 0` and `python analysis/plot_latency.py` work out of the box.
```
