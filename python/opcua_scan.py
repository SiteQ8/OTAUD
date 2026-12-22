#!/usr/bin/env python3
"""OTAUD: whether an OPC UA server answers, and what to look at in it by hand.

It says hello and reads the reply. How secure the server is stands in its list of endpoints, which an OPC UA
client such as UaExpert shows.
"""

import struct

from common import Device, Findings, options, printable, stop


def hello(target, port):
    url = f"opc.tcp://{target}:{port}".encode()
    body = struct.pack("<5I", 0, 65535, 65535, 0, 0) + struct.pack("<I", len(url)) + url
    return b"HELF" + struct.pack("<I", len(body) + 8) + body


def main():
    args = options("Whether an OPC UA server answers, and what to look at in it by hand.", 4840).parse_args()
    device = Device(args.target, args.port, args.timeout)
    if not device.answers():
        stop(device, "OPC UA")

    findings = Findings()
    answer = device.ask(hello(args.target, args.port))
    if answer[:3] == b"ACK":
        findings.add("info", f"An OPC UA server answers on port {args.port}")
    elif answer[:3] == b"ERR" and len(answer) >= 12:
        code = struct.unpack("<I", answer[8:12])[0]
        findings.add("info", f"An OPC UA server refused the hello with code {code:#010x}. {printable(answer[16:])}".strip())
    else:
        findings.add("info", f"Port {args.port} is open, and what answers is not OPC UA")
        findings.show(args.json)
        return
    findings.add("hand", "Is there an endpoint with the security mode None?", "Turn it off. Keep only SignAndEncrypt.")
    findings.add("hand", "Does an endpoint offer Basic128Rsa15 or Basic256?", "Both are retired. Keep Basic256Sha256 or newer.")
    findings.add("hand", "Does an endpoint take an anonymous user?", "Turn it off, and give each client an account or a certificate.")
    findings.add("hand", "Which client certificates does the server trust?", "Accept each one by hand, and remove the ones of old machines.")
    findings.show(args.json)


if __name__ == "__main__":
    main()
