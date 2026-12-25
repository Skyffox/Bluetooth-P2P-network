"""
The chat window of the application.
"""

from __future__ import annotations

import time
import tkinter as tk
from queue import Queue
from tkinter.font import Font
from typing import Any, Callable

from src.packets.packets import ChatTypes, CommandTypes

FONT_FAMILY = "Calibris"
# Limits on the length of a nickname (exclusive).
MIN_NICKNAME_LENGTH = 3
MAX_NICKNAME_LENGTH = 13
# Value of selected_server before the list of nodes has been received.
NO_SERVER_LIST = -2
# Value of selected_server for creating a new network instead of joining one.
CREATE_ROOM = -1
# Update the window 60 times per second, which keeps the CPU usage down.
FRAME_INTERVAL_SECONDS = 1 / 60


class MainWindow:
    """GUI window with a start screen to choose a node and a nickname, and a chat screen."""

    def __init__(self, gui_input: Queue, gui_output: Queue, title: str, root: tk.Tk | None = None) -> None:
        """Create the window.

        Args:
            gui_input: Updates for the GUI from the handler.
            gui_output: Commands from the GUI to the handler.
            title: The title of the window.
            root: An existing Tk root window, or None to create one.
        """
        self.root = root or tk.Tk()
        self.root.title(title)
        self.root.resizable(False, False)
        self.quit_state = False
        self.line = ""
        self.nickname = ""
        self.created_room = False
        self.pressed_refresh = False
        self.selected_server = NO_SERVER_LIST

        self.gui_input_queue = gui_input
        self.gui_output_queue = gui_output

        # The frames are the different screens of the GUI; f1 is the start screen and f2 the chat screen.
        self.f1 = tk.Frame(self.root)
        self.f2 = tk.Frame(self.root)
        self.f3 = tk.Frame(self.root)
        self.f4 = tk.Frame(self.root)

        normal_font = Font(family=FONT_FAMILY, size=12)

        self.frames = [self.f1, self.f2, self.f3, self.f4]
        for frame in self.frames:
            frame.grid(row=0, column=0, sticky="news")

        self.current_frame = self.f1

        # Start screen: the nickname entry and the refresh button.
        label = tk.Label(self.f1, text="Select a room and create a nickname")
        label.config(font=(FONT_FAMILY, 16))
        label.pack()
        self.e = tk.Entry(self.f1)
        self.e.configure(font=normal_font)
        self.e.focus_set()
        self.e.pack()

        self.btn_refresh = tk.Button(self.f1, text="Refresh", command=self.refresh)
        self.btn_refresh.config(height=4, width=20)
        self.btn_refresh.pack(side=tk.BOTTOM)

        # Chat screen: the chat log with a scrollbar.
        scrolly = tk.Scrollbar(self.f2)
        scrolly.pack(side=tk.RIGHT, fill=tk.Y)
        self.txt_log = tk.Text(self.f2)

        self.txt_log.config(width=70, height=30)
        self.txt_log.config(state="disabled")
        self.txt_log.configure(font=normal_font)
        self.txt_log.pack(fill=tk.BOTH)
        scrolly.config(command=self.txt_log.yview)
        self.txt_log.config(yscrollcommand=scrolly.set)

        # Chat screen: the prompt and its buttons.
        self.prompt = tk.Entry(self.f2)
        self.prompt.configure(font=normal_font)
        self.prompt.pack(expand=1, fill=tk.X)

        btn_ok = tk.Button(self.f2, text="Ok", command=self.submit)
        btn_clear = tk.Button(self.f2, text="Clear", command=self.clear)
        btn_quit = tk.Button(self.f2, text="Quit", fg="red", command=self.quit)
        btn_back = tk.Button(self.f2, text="Back", command=self.back)
        btn_ok.pack(side=tk.RIGHT)
        btn_clear.pack(side=tk.RIGHT)
        btn_quit.pack(side=tk.LEFT)
        btn_back.pack(side=tk.LEFT)

        self.root.bind("<Return>", lambda event: btn_ok.invoke(), add="+")
        self.root.bind("<Escape>", lambda event: btn_quit.invoke())

        # Start screen: the button that goes to the chat screen.
        self.x = tk.Button(self.f1, text="Go to chat", state=tk.DISABLED, command=self.join_chat)
        self.x.pack()

        self.root.bind("<Return>", lambda event: self.x.invoke(), add="+")

        self.raise_frame(self.f1)

    def back(self) -> None:
        """Go back to the start screen."""
        self.gui_output_queue.put((CommandTypes.BACK, None))
        self.raise_frame(self.f1)

    def refresh(self) -> None:
        """Search for nodes in reach."""
        self.pressed_refresh = True
        self.gui_output_queue.put((CommandTypes.REFRESH, None))
        self.btn_refresh["state"] = "disabled"

    def join_chat(self) -> None:
        """Join the selected network and go to the chat screen."""
        if self.current_frame != self.f1:
            return

        self.gui_output_queue.put((CommandTypes.CONNECT, (self.selected_server, self.nickname)))
        self.raise_frame(self.f2)

    def quit(self) -> None:
        """Stop the window at its next update."""
        self.quit_state = True

    def submit(self) -> None:
        """Take the text of the prompt as the next line and clear the prompt."""
        self.line = self.prompt.get()
        self.prompt.delete(0, tk.END)

    def raise_frame(self, frame: tk.Frame) -> None:
        """Show a screen.

        Args:
            frame: The frame of the screen.
        """
        self.current_frame = frame
        frame.tkraise()

    def give_time(self) -> str:
        """Return the current local time as [HH:MM:SS]."""
        return f"[{time.strftime('%H:%M:%S', time.localtime())}]"

    def getline(self) -> str:
        """Return the submitted line, or an empty string if nothing was submitted, and clear it."""
        line, self.line = self.line, ""
        return line

    def write(self, text: str, username: str | None = None) -> None:
        """Add text to the chat log, with the time and the username.

        Args:
            text: The text to add.
            username: The author of the text; defaults to the own nickname.
        """
        if username is None:
            username = self.nickname
        self.txt_log.config(state="normal")
        self.txt_log.insert(tk.END, f"{self.give_time()} {username}: {text}")
        self.txt_log.yview(tk.END)
        self.txt_log.config(state="disabled")

    def writeln(self, text: str, username: str | None = None) -> None:
        """Add a line to the chat log, with the time and the username.

        Args:
            text: The line to add.
            username: The author of the line; defaults to the own nickname.
        """
        self.write(f"{text}\n", username)

    def write_network(self, usernames: dict[str, str]) -> None:
        """Write the nodes of the network to the chat log.

        Args:
            usernames: The username per mac address.
        """
        if not usernames:
            self.writeln("No nodes in network.", "SYSTEM")
            return

        self.writeln("Network nodes:", "SYSTEM")
        self.writeln("Mac address - Username", "SYSTEM")
        for mac, name in usernames.items():
            self.writeln(f"{mac} - {name}", "SYSTEM")

    def clear(self) -> None:
        """Clear the chat log."""
        self.txt_log.config(state="normal")
        self.txt_log.delete(0.0, tk.END)
        self.txt_log.config(state="disabled")

    def update(self) -> bool:
        """Update the window.

        Returns:
            True on success, False if the application should quit.
        """
        if self.quit_state:
            return False
        self.root.update()

        time.sleep(FRAME_INTERVAL_SECONDS)
        return True

    def select_server(self, index: int) -> None:
        """Select the node to connect to.

        Args:
            index: The index of the node in the list of nodes in reach, or CREATE_ROOM.
        """
        self.selected_server = index

    def update_nodes(self, nodes: list[Any]) -> None:
        """Show a radio button for every node in reach, and one to create a new network.

        Args:
            nodes: The nodes in reach.
        """
        def select(index: int) -> Callable[[], None]:
            """Return a callback that selects the node at the index."""
            return lambda: self.select_server(index)

        self.selected_server = CREATE_ROOM

        if not self.created_room:
            tk.Radiobutton(self.f1, text="Create room", indicatoron=0, width=30, padx=30, command=select(CREATE_ROOM)).pack()
            self.created_room = True

        for index, node in enumerate(nodes):
            tk.Radiobutton(self.f1, text=node, indicatoron=0, width=30, padx=30, value=index, command=select(index)).pack()

    def handle_chat(self, packet: tuple[Any, Any] | None) -> None:
        """Show an update from the handler.

        Args:
            packet: The update type and its data.
        """
        if not packet:
            return

        chat_type, data = packet
        if chat_type == ChatTypes.NODES:
            self.update_nodes(data)
        elif chat_type == ChatTypes.NETWORK:
            self.write_network(data)
        elif chat_type == CommandTypes.REFRESH:
            self.pressed_refresh = False
            self.btn_refresh["state"] = "normal"
        else:
            name, message = data
            self.writeln(message, name)

    def run(self) -> None:
        """Run the window until the user quits."""
        while self.update():
            # Enable joining once a valid nickname is entered and the nodes in reach are known.
            nickname = self.e.get()
            if nickname and self.current_frame == self.f1:
                if MIN_NICKNAME_LENGTH < len(nickname) < MAX_NICKNAME_LENGTH and self.selected_server > NO_SERVER_LIST and not self.pressed_refresh:
                    self.nickname = nickname
                    self.x["state"] = "normal"
                else:
                    self.x["state"] = "disabled"

            line = self.getline()
            if line:
                self.writeln(line)
                self.gui_output_queue.put((CommandTypes.GUI, line))

            if not self.gui_input_queue.empty():
                self.handle_chat(self.gui_input_queue.get())
