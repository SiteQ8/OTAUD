"""What the protocol scripts share: how they ask a device, and how they say what they found."""

import argparse
import json
import socket
import ssl
import sys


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

    def add(self, level, text, todo=""):
        self.append({"level": level, "text": text, "todo": todo})

    def show(self, as_json=False):
        if as_json:
            print(json.dumps(self, indent=2, ensure_ascii=False))
            return
        for f in self:
            print(f"  {self.WORDS[f['level']]:<9} {f['text']}")
            if f["todo"]:
                print(f"  {'':<9} {f['todo']}")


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
