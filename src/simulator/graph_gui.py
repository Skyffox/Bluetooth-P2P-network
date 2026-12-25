"""
Graph editor to design a network topology and start a simulated chat node for every vertex.

Adapted from https://github.com/npanov/simple-qt5-graph-editor.

Usage (from the repository root): python src/simulator/graph_gui.py MON ARG
"""

from __future__ import annotations

import math
import operator
import os
import sys
from typing import Any

import psutil
from PyQt5.QtCore import QPoint, Qt
from PyQt5.QtGui import QIcon, QPainter
from PyQt5.QtWidgets import QAction, QApplication, QMainWindow, QSizePolicy, QSlider, QWidget, qApp

from vertex_edge import Edge, Vertex

# This script runs from its own directory, so make the repository root importable for the shared options.
sys.path.insert(1, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.options import USAGE  # pylint: disable=wrong-import-position

ICON_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resources")
# The port of a vertex is its number plus this offset.
BASE_PORT = 49129
SIMULATION_COMMAND = "make run-simulation"
UNREACHABLE = 999999999


class MainWindow(QMainWindow):
    """The editor window with a toolbar to edit the graph and to start and stop the simulated nodes."""

    MODE_VERTEX = "V"
    MODE_VERTEX_DEL = "D"
    MODE_EDGE = "E"
    MODE_FIND = "P"

    MSG_MODE_VERTEX = "Vertex insert and move mode"
    MSG_MODE_VERTEX_DEL = "Vertex delete mode"
    MSG_MODE_EDGE = "Edge insert mode"
    MSG_MODE_FIND = "Path find mode"

    def __init__(self) -> None:
        """Create and show the window."""
        super().__init__()
        self.init_ui()

    def _action(self, icon: str, text: str, handler: Any, shortcut: str | None = None) -> QAction:
        """Create a toolbar action.

        Args:
            icon: The file name of the icon.
            text: The text of the action.
            handler: The function that is called when the action is triggered.
            shortcut: The keyboard shortcut, if any.

        Returns:
            The action.
        """
        action = QAction(QIcon(os.path.join(ICON_DIR, icon)), text, self)
        if shortcut:
            action.setShortcut(shortcut)
        action.triggered.connect(handler)
        return action

    def init_ui(self) -> None:
        """Build the canvas, the toolbar and the status bar."""
        self.mode = self.MODE_VERTEX

        self.setGeometry(300, 300, 500, 500)
        self.setWindowTitle("Simple graph")

        self.canvas = Canvas()
        self.setCentralWidget(self.canvas)

        exit_action = self._action("exit24.png", "Exit", self.onshutdown, "Ctrl+Q")
        insert_vertex_action = self._action("vertex.png", "Vertex", self.vertex_mode, "Ctrl+V")
        add_edge_action = self._action("edge.png", "Edge", self.edge_mode, "Ctrl+E")
        start_nodes_action = self._action("start.png", "Start", self.start_nodes)
        delete_vertex_action = self._action("delete.png", "Delete", self.delete_mode, "Ctrl+D")
        stop_action = self._action("stop.png", "Stop", self.kill_processes, "Ctrl+S")
        find_path_action = self._action("find.png", "Path", self.find_mode, "Ctrl+P")

        self.statusBar().showMessage(self.MSG_MODE_VERTEX)

        self.toolbar = self.addToolBar("Simple graph")
        self.toolbar.addAction(insert_vertex_action)
        self.toolbar.addAction(add_edge_action)
        self.toolbar.addAction(delete_vertex_action)
        self.toolbar.addAction(find_path_action)

        slider = QSlider(Qt.Horizontal)
        slider.valueChanged.connect(self.vertex_resize)
        slider.setMinimum(1)
        slider.setMaximum(15)

        self.toolbar.addWidget(slider)
        self.toolbar.addAction(start_nodes_action)
        self.toolbar.addAction(stop_action)
        spacer = QWidget()
        spacer.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Expanding)
        self.toolbar.addWidget(spacer)
        self.toolbar.addAction(exit_action)

        self.show()

    def kill_processes(self) -> None:
        """Stop all simulated nodes that were started with SIMULATION_COMMAND."""
        for process in psutil.process_iter():
            try:
                if SIMULATION_COMMAND in " ".join(process.cmdline()):
                    # The make process starts a shell, which starts the Python process of the node.
                    node_process = process.children()[0].children()[0]
                    print(f"PID to be terminated: {node_process.pid}")
                    node_process.terminate()
            except (psutil.Error, IndexError):
                continue  # The process ended, is not accessible, or has not started its node yet.

    def onshutdown(self) -> None:
        """Stop all simulated nodes and close the editor."""
        self.kill_processes()
        qApp.quit()

    def start_nodes(self) -> None:
        """Start a simulated node in its own terminal for every vertex, with the vertices it shares an edge with as neighbours."""
        edges = [edge for vertex_edges in self.canvas.edges.values() for edge in vertex_edges]

        for vertex in self.canvas.vertices:
            devices = [f"{vertex.adress}-{vertex.name}-{vertex.port + BASE_PORT}"]
            for edge in edges:
                if vertex is edge.v1 or vertex is edge.v2:
                    neighbour = edge.v2 if vertex is edge.v1 else edge.v1
                    devices.append(f"{neighbour.adress}-{neighbour.name}-{neighbour.port + BASE_PORT}")

            command = f'gnome-terminal --command="{SIMULATION_COMMAND} MON={sys.argv[1]} ARG={sys.argv[2]} SIM={"+".join(devices)}"'
            print(command)
            os.system(command)

    def vertex_resize(self, value: int) -> None:
        """Change the size of the vertices.

        Args:
            value: The new radius.
        """
        self.canvas.point_radius = value
        self.canvas.update()

    def _set_mode(self, mode: str, message: str) -> None:
        """Switch the canvas to another editing mode and show it in the status bar.

        Args:
            mode: The new mode.
            message: The description of the mode.
        """
        self.canvas.mode = mode
        self.canvas.selected_vertex_idx = None
        self.canvas.draggin_idx = []
        self.statusBar().showMessage(message)

    def vertex_mode(self) -> None:
        """Switch to inserting and moving vertices."""
        self._set_mode(self.MODE_VERTEX, self.MSG_MODE_VERTEX)

    def delete_mode(self) -> None:
        """Switch to deleting vertices."""
        self._set_mode(self.MODE_VERTEX_DEL, self.MSG_MODE_VERTEX_DEL)

    def edge_mode(self) -> None:
        """Switch to inserting edges."""
        self._set_mode(self.MODE_EDGE, self.MSG_MODE_EDGE)

    def find_mode(self) -> None:
        """Switch to finding shortest paths."""
        self._set_mode(self.MODE_FIND, self.MSG_MODE_FIND)


class Canvas(QWidget):
    """The drawing area that holds the graph and handles the mouse."""

    point_radius = 3
    DELTA = 3

    def __init__(self, parent: QWidget | None = None) -> None:  # pylint: disable=unused-argument
        """Create an empty canvas."""
        super().__init__()

        self.setGeometry(0, 0, 400, 400)
        self.vertices: list[Vertex] = []
        # The edges per vertex, keyed by id(vertex).
        self.edges: dict[int, list[Edge]] = {}
        # Indices of the vertices being dragged; the last one follows the mouse.
        self.draggin_idx: list[int] = []
        self.selected_vertex_idx: int | None = None
        self.mode = MainWindow.MODE_VERTEX
        self.control_pressed = False

    def paintEvent(self, event: Any) -> None:  # pylint: disable=invalid-name,unused-argument
        """Draw the graph (Qt event handler)."""
        painter = QPainter()
        painter.begin(self)
        self.draw_graph(painter)
        painter.end()

    def draw_graph(self, painter: QPainter) -> None:
        """Draw the vertices, with the selected one red and the dragged ones blue, and the edges.

        Args:
            painter: The painter of the canvas.
        """
        painter.setPen(Qt.black)
        painter.setBrush(Qt.black)

        for index, vertex in enumerate(self.vertices):
            if index == self.selected_vertex_idx:
                painter.setBrush(Qt.red)
            elif index in self.draggin_idx:
                painter.setBrush(Qt.blue)

            painter.drawEllipse(QPoint(int(vertex.x), int(vertex.y)), self.point_radius * 2, self.point_radius * 2)
            painter.setBrush(Qt.black)

        for edges in self.edges.values():
            for edge in edges:
                painter.drawLine(int(edge.v1.x), int(edge.v1.y), int(edge.v2.x), int(edge.v2.y))

    @staticmethod
    def _get_point(event: Any) -> tuple[int, int]:
        """Return the position of a mouse event."""
        return event.pos().x(), event.pos().y()

    def _capture_vertex(self, x: int, y: int) -> int | None:
        """Return the index of the vertex at a position.

        Args:
            x: The x coordinate.
            y: The y coordinate.

        Returns:
            The index of the nearest vertex within its radius of the position, or None if there is none.
        """
        point = Vertex([x, y])
        distances = [math.sqrt(sum((a - b) ** 2 for a, b in zip(vertex, point))) for vertex in self.vertices]
        if distances and min(distances) < self.point_radius + self.DELTA:
            captured_vertex_idx, _ = min(enumerate(distances), key=operator.itemgetter(1))
            return captured_vertex_idx
        return None

    def add_vertex(self, x: int, y: int) -> None:
        """Add a vertex, which gets its own port, address and name.

        Args:
            x: The x coordinate.
            y: The y coordinate.
        """
        new_vertex = Vertex([x, y], False)
        self.vertices.append(new_vertex)
        self.edges[id(new_vertex)] = []

    def delete_vertex(self, vertex_idx: int) -> None:
        """Delete a vertex with all its edges and free its port.

        Args:
            vertex_idx: The index of the vertex.
        """
        vertex = self.vertices[vertex_idx]
        for vertex_id in self.edges:
            self.edges[vertex_id] = [edge for edge in self.edges[vertex_id] if edge.v2 is not vertex]
        del self.edges[id(vertex)]
        del self.vertices[vertex_idx]
        Vertex.free_ports.append(vertex.port)

    def add_edge(self, v1_idx: int, v2_idx: int, directed: bool = False) -> None:
        """Add an edge between two vertices, unless it already exists in either direction.

        Args:
            v1_idx: The index of the first vertex.
            v2_idx: The index of the second vertex.
            directed: Whether the edge is directed.
        """
        v1 = self.vertices[v1_idx]
        v2 = self.vertices[v2_idx]
        new_edge = Edge(v1, v2, directed)
        new_edge_backwards = Edge(v2, v1, directed)
        if new_edge not in self.edges[id(v1)] and new_edge_backwards not in self.edges[id(v2)]:
            self.edges[id(v1)].append(new_edge)

    def grab_vertex(self, vertex_idx: int) -> None:
        """Start dragging a vertex; with Ctrl held, add it to or remove it from the dragged vertices instead.

        Args:
            vertex_idx: The index of the vertex.
        """
        if QApplication.keyboardModifiers() == Qt.ControlModifier:
            if vertex_idx not in self.draggin_idx:
                self.draggin_idx.append(vertex_idx)
            else:
                self.draggin_idx.remove(vertex_idx)

            self.control_pressed = True
            self.update()

        elif self.control_pressed:
            if vertex_idx in self.draggin_idx:
                self.draggin_idx.remove(vertex_idx)
            # The clicked vertex must be the last one, as the dragged vertices follow it.
            self.draggin_idx.append(vertex_idx)
            self.control_pressed = False

        else:
            self.draggin_idx = [vertex_idx]

    def _select_or_act(self, captured_vertex_idx: int, action: Any) -> None:
        """Select a vertex, deselect it when clicked again, or act on the selected and the clicked vertex.

        Args:
            captured_vertex_idx: The index of the clicked vertex.
            action: The function to call with the selected and the clicked vertex index.
        """
        if self.selected_vertex_idx is None:
            self.selected_vertex_idx = captured_vertex_idx
        elif self.selected_vertex_idx == captured_vertex_idx:
            self.selected_vertex_idx = None
        else:
            action(self.selected_vertex_idx, captured_vertex_idx)
            self.selected_vertex_idx = None
        self.update()

    def _print_shortest_paths(self, source_idx: int, _target_idx: int) -> None:
        """Print the shortest distances and paths from a vertex."""
        distances, chain = self.dijkstra(source_idx)
        print("#" * 30, " Dijkstra result ", "#" * 30)
        print(distances, chain)

    def mousePressEvent(self, event: Any) -> None:  # pylint: disable=invalid-name
        """Handle a mouse click according to the mode (Qt event handler)."""
        if event.button() != Qt.LeftButton:
            return

        x, y = self._get_point(event)
        captured_vertex_idx = self._capture_vertex(x, y)

        if self.mode == MainWindow.MODE_VERTEX:
            if captured_vertex_idx is not None:
                self.grab_vertex(captured_vertex_idx)
            else:
                self.add_vertex(x, y)
                self.update()

        elif self.draggin_idx:
            return  # Edges, deletes and paths are only handled when no vertices are being dragged.

        elif self.mode == MainWindow.MODE_EDGE:
            if captured_vertex_idx is not None:
                self._select_or_act(captured_vertex_idx, self.add_edge)

        elif self.mode == MainWindow.MODE_VERTEX_DEL:
            if captured_vertex_idx is not None:
                self.delete_vertex(captured_vertex_idx)
            self.update()

        elif self.mode == MainWindow.MODE_FIND:
            if captured_vertex_idx is not None:
                self._select_or_act(captured_vertex_idx, self._print_shortest_paths)

    def _move_dragged_vertices(self, event: Any) -> None:
        """Move the dragged vertices so that the last one is at the mouse position."""
        moving_vertices = [self.vertices[i] for i in self.draggin_idx]
        last_vertex = moving_vertices[-1]

        x, y = self._get_point(event)
        x_delta = x - last_vertex.x
        y_delta = y - last_vertex.y

        for vertex in moving_vertices:
            vertex.x += x_delta
            vertex.y += y_delta

        self.update()

    def mouseMoveEvent(self, event: Any) -> None:  # pylint: disable=invalid-name
        """Drag the grabbed vertices (Qt event handler)."""
        if self.draggin_idx and not self.control_pressed:
            self._move_dragged_vertices(event)

    def mouseReleaseEvent(self, event: Any) -> None:  # pylint: disable=invalid-name
        """Drop the grabbed vertices (Qt event handler)."""
        if event.button() == Qt.LeftButton and self.draggin_idx and not self.control_pressed:
            self._move_dragged_vertices(event)
            self.draggin_idx = []
            self.update()

    def dijkstra(self, v1_idx: int) -> tuple[dict[int, float], dict[int, int]]:
        """Compute the shortest distances from a vertex over the edges, with the edge lengths as weights.

        Args:
            v1_idx: The index of the source vertex.

        Returns:
            The distance and the previous vertex on the shortest path for every vertex, both keyed by id(vertex);
            the previous vertex is -1 for the source and for unreachable vertices.
        """
        source = self.vertices[v1_idx]

        dist = {id(vertex): UNREACHABLE for vertex in self.vertices}
        prev = {id(vertex): -1 for vertex in self.vertices}
        visited: set[int] = set()

        dist[id(source)] = 0

        while len(visited) != len(dist):
            current = min((vertex_id for vertex_id in dist if vertex_id not in visited), key=dist.get)
            visited.add(current)

            for edge in self.edges[current]:
                neighbour = id(edge.v2)
                if neighbour in dist and neighbour not in visited:
                    alternative = dist[current] + abs(edge)
                    if alternative < dist[neighbour]:
                        dist[neighbour] = alternative
                        prev[neighbour] = current

        return dist, prev


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print(USAGE)
    else:
        app = QApplication(sys.argv)
        window = MainWindow()
        sys.exit(app.exec_())
