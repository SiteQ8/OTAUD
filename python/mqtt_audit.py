#!/usr/bin/env python3
"""OTAUD: whether an MQTT broker takes anyone, and whether it lets them listen to everything."""

import struct

from common import Device, Findings, options, stop

ACCEPTED = 0
WELL_KNOWN = [("admin", "admin"), ("admin", "password"), ("admin", "public"), ("mqtt", "mqtt"), ("user", "user"),
              ("guest", "guest"), ("admin", ""), ("mosquitto", "mosquitto"), ("emqx", "public")]


def text(value):
    return struct.pack(">H", len(value.encode())) + value.encode()


def packet(kind, body):
    length, size = b"", len(body)
    while True:
        size, seven = divmod(size, 128)
        length += bytes([seven | (0x80 if size else 0)])
        if not size:
            return bytes([kind]) + length + body


def connect(name, user=None, password=None):
    flags = 0x02 | (0x80 if user is not None else 0) | (0x40 if password is not None else 0)
    body = text("MQTT") + bytes([4, flags]) + struct.pack(">H", 60) + text(name)
    return packet(0x10, body + (text(user) if user is not None else b"") + (text(password) if password is not None else b""))


SUBSCRIBE_TO_ALL = packet(0x82, struct.pack(">H", 1) + text("#") + b"\x00")


class MQTTAuditor:
    def __init__(self, device):
        self.device = device
        self.findings = Findings()

    def signs_in(self, *who):
        """True or False for what the broker said, None when it said nothing that is MQTT."""
        answer = self.device.ask(connect("otaud", *who))
        if len(answer) < 4 or answer[0] & 0xF0 != 0x20:
            return None
        return answer[3] == ACCEPTED

    def anonymous(self):
        taken = self.signs_in()
        if taken:
            self.findings.add("critical", "The broker takes a client that gives no name and no password",
                              "Turn anonymous clients off, and give each device an account of its own.")
        elif taken is False:
            self.findings.add("info", "The broker asks for a name and a password")
        return taken

    def everything(self):
        answer = self.device.ask(connect("otaud"), SUBSCRIBE_TO_ALL)
        if answer[:1] == b"\x90" and answer[-1] < 0x80:
            self.findings.add("critical", "Such a client may listen to every topic", "Limit each account to its own topics.")

    def well_known_passwords(self):
        for user, password in WELL_KNOWN:
            if self.signs_in(user, password):
                self.findings.add("critical", f"The broker lets {user} in with a well known password", "Change it now.")
                return
        self.findings.add("info", f"The broker refused {len(WELL_KNOWN)} well known passwords")

    def encryption(self):
        if self.device.tls:
            return
        try:
            with self.device.connect(port=8883, tls=True) as sock:
                self.findings.add("info", f"The same broker answers on port 8883 with {sock.version()}",
                                  "Move the clients there, then close the port without encryption.")
        except OSError:
            self.findings.add("warning", "There is no encrypted port 8883", "Turn TLS on in the broker.")


def main():
    parser = options("Whether an MQTT broker takes anyone, and lets them listen to everything.", 1883)
    parser.add_argument("--passwords", action="store_true", help="also try well known passwords, which can lock an account")
    args = parser.parse_args()

    device = Device(args.target, args.port, args.timeout, tls=args.port in (8883, 8884))
    if not device.answers():
        stop(device, "MQTT")
    audit = MQTTAuditor(device)
    if not device.tls:
        audit.findings.add("critical", f"MQTT answers on port {args.port}, where nothing is encrypted", "Use port 8883.")
    if audit.anonymous():
        audit.everything()
    elif args.passwords:
        audit.well_known_passwords()
    audit.encryption()
    audit.findings.show(args.json)


if __name__ == "__main__":
    main()
