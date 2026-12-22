#!/usr/bin/env python3
"""OTAUD: whether a DNP3 outstation answers, and to which addresses.

It asks for the status of the link, which changes nothing in the outstation, and it does not broadcast.
"""

import struct

from common import Device, Findings, options, stop

START = b"\x05\x64"
REQUEST_LINK_STATUS = 0xC9
MASTER = 3
ADDRESSES = [1, 2, 3, 4, 5, 10, 20, 100, 200]


def crc(data):
    """The checksum of DNP3. An outstation drops a frame without a word when it is wrong."""
    value = 0
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ 0xA6BC if value & 1 else value >> 1
    return value ^ 0xFFFF


def frame(control, destination, source):
    head = START + struct.pack("<BBHH", 5, control, destination, source)
    return head + struct.pack("<H", crc(head))


def main():
    args = options("Whether a DNP3 outstation answers, and to which addresses.", 20000).parse_args()
    device = Device(args.target, args.port, args.timeout)
    if not device.answers():
        stop(device, "DNP3")

    findings = Findings()
    findings.add("warning", f"Port {args.port} answers", "Let only the known masters connect.")
    found = [a for a in ADDRESSES if device.ask(frame(REQUEST_LINK_STATUS, a, MASTER))[:2] == START]
    if found:
        findings.add("critical", "An outstation answers a stranger at these addresses: " + ", ".join(map(str, found)),
                     "Set the outstation to answer only the addresses of its masters.")
    else:
        findings.add("info", "No outstation answered at the addresses " + ", ".join(map(str, ADDRESSES)))
    findings.add("hand", "Is Secure Authentication on?",
                 "It works above the link, so nobody can tell from here. Look in the settings of the outstation.")
    findings.show(args.json)


if __name__ == "__main__":
    main()
