"""What the protocol scripts share: how they ask a device, and how they say what they found."""

import argparse
import json
import shutil
import socket
import ssl
import sys
import textwrap


class Device:
    """One address and port. Every question goes over a connection of its own."""

    def __init__(self, target, port, timeout=5, tls=False):
        self.target, self.port, self.timeout, self.tls = target, port, timeout, tls

    def connect(self, port=None, tls=None):
        sock = socket.create_connection((self.target, port or self.port), timeout=self.timeout)
        if self.tls if tls is None else tls:
            # the point is to see what answers, so any certificate will do
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=self.target)
        return sock

    def ask(self, *packets):
        """The answer to the last packet, or nothing."""
        try:
            with self.connect() as sock:
                answer = b""
                for packet in packets:
                    sock.sendall(packet)
                    answer = sock.recv(4096)
                return answer
        except OSError:
            return b""

    def answers(self):
        try:
            self.connect().close()
            return True
        except OSError:
            return False


class Findings(list):
    """What was found, with the four levels that otaud.sh uses."""

    WORDS = {"critical": "critical", "warning": "warning", "hand": "by hand", "info": "info"}
    COLOURS = {"critical": "\x1b[31m", "warning": "\x1b[33m", "todo": "\x1b[2m"}

    def add(self, level, text, todo=""):
        self.append({"level": level, "text": text, "todo": todo})

    def show(self, as_json=False):
        if as_json:
            print(json.dumps(self, indent=2, ensure_ascii=False))
            return
        # on a terminal a long line breaks at a word, and the levels have the colours of otaud.sh
        reader = sys.stdout.isatty()
        width = max(20, shutil.get_terminal_size().columns - 12) if reader else 0
        for f in self:
            self.line(self.WORDS[f["level"]], f["text"], f["level"], reader, width)
            if f["todo"]:
                self.line("", f["todo"], "todo", reader, width)

    def line(self, word, text, kind, reader, width):
        paint = self.COLOURS.get(kind, "") if reader else ""
        for at, piece in enumerate(textwrap.wrap(text, width) if width else [text]):
            word = word if at == 0 else ""
            if not paint:
                print(f"  {word:<9} {piece}")
            elif kind == "todo":
                print(f"  {'':<9} {paint}{piece}\x1b[0m")
            else:
                print(f"  {paint}{word:<9}\x1b[0m {piece}")


def options(description, port):
    parser = argparse.ArgumentParser(
        description=description, epilog="Use it only on systems that you own or have written permission to test.")
    parser.add_argument("--target", "-t", required=True, help="the address of the device")
    parser.add_argument("--port", "-p", type=int, default=port, help=f"its port, {port} if you leave it out")
    parser.add_argument("--timeout", type=int, default=5, help="seconds to wait for an answer")
    parser.add_argument("--json", action="store_true", help="print the findings as JSON")
    return parser


def printable(raw):
    """What a device sent, without anything that a terminal would act on."""
    return "".join(c for c in raw.decode("utf-8", errors="replace") if c.isprintable())


def stop(device, name):
    print(f"{name} does not answer at {device.target}:{device.port}", file=sys.stderr)
    sys.exit(1)
