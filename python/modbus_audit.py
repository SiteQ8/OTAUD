#!/usr/bin/env python3
"""OTAUD: what a Modbus TCP device tells anyone who asks.

It only reads. It never sends a write, not even to see whether one would be taken, because on a running
controller there is no harmless write.
"""

import struct

from common import Device, Findings, options, printable, stop

READ_HOLDING_REGISTERS = 0x03
READ_DEVICE_ID = 0x2B
UNITS = [*range(11), 100, 200, 247, 255]
REGISTERS = (0, 100, 1000, 4000)

# the functions that read, each with a question that asks for as little as it can
READS = {
    "coils": bytes([0x01]) + struct.pack(">HH", 0, 1),
    "discrete inputs": bytes([0x02]) + struct.pack(">HH", 0, 1),
    "holding registers": bytes([READ_HOLDING_REGISTERS]) + struct.pack(">HH", 0, 1),
    "input registers": bytes([0x04]) + struct.pack(">HH", 0, 1),
    "exception status": bytes([0x07]),
    "an echo": bytes([0x08]) + struct.pack(">HH", 0, 0),
    "server ID": bytes([0x11]),
    "device identification": bytes([READ_DEVICE_ID, 0x0E, 0x01, 0x00]),
}


class ModbusAuditor:
    def __init__(self, device):
        self.device = device
        self.findings = Findings()
        self.count = 0

    def ask(self, unit, pdu):
        """The answer without its header, or nothing. A refusal has the top bit of its first byte set."""
        self.count += 1
        answer = self.device.ask(struct.pack(">HHHB", self.count, 0, len(pdu) + 1, unit) + pdu)
        return answer[7:]

    def units(self):
        found = []
        for unit in UNITS:
            answer = self.ask(unit, READS["holding registers"])
            if answer and answer[0] < 0x80:
                found.append(unit)
        if found:
            self.findings.add("warning", "These unit numbers answer: " + ", ".join(map(str, found)),
                              "Turn off the ones that the plant does not use.")
        return found

    def functions(self, unit):
        allowed = [name for name, pdu in READS.items() if self.ask(unit, pdu)[:1] == pdu[:1]]
        if allowed:
            self.findings.add(
                "critical", f"Unit {unit} lets anyone read its " + ", ".join(allowed),
                "Whoever can read can usually write too. This script does not try. Let only the SCADA servers reach the port.")

    def nameplate(self, unit):
        answer = self.ask(unit, READS["device identification"])
        if answer[:1] != bytes([READ_DEVICE_ID]) or len(answer) < 7:
            return
        names = {0: "Vendor", 1: "Product", 2: "Version"}
        at = 7
        for _ in range(answer[6]):
            if at + 2 > len(answer):
                break
            number, length = answer[at], answer[at + 1]
            self.findings.add("info", f"{names.get(number, f'Object {number}')}: {printable(answer[at + 2:at + 2 + length])}")
            at += 2 + length

    def registers(self, unit):
        for start in REGISTERS:
            answer = self.ask(unit, struct.pack(">BHH", READ_HOLDING_REGISTERS, start, 10))
            if answer[:1] == bytes([READ_HOLDING_REGISTERS]) and len(answer) > 2:
                raw = answer[2:2 + answer[1]]
                values = struct.unpack(f">{len(raw) // 2}H", raw[:len(raw) // 2 * 2])
                self.findings.add("warning", f"Holding registers {start} to {start + 9} hold " + ", ".join(map(str, values)),
                                  "These are live values of the process.")


def main():
    parser = options("What a Modbus TCP device tells anyone who asks. It only reads.", 502)
    parser.add_argument("--unit-id", "-u", type=int, default=1, help="the unit number to look at first, 1 if you leave it out")
    args = parser.parse_args()

    device = Device(args.target, args.port, args.timeout)
    if not device.answers():
        stop(device, "Modbus")
    audit = ModbusAuditor(device)
    audit.findings.add("critical", "Modbus answers. It never asks who is calling.",
                       "Let only the SCADA servers reach it, and raise an alarm for a write from anywhere else.")
    found = audit.units()
    unit = args.unit_id if args.unit_id in found or not found else found[0]
    audit.functions(unit)
    audit.nameplate(unit)
    audit.registers(unit)
    audit.findings.show(args.json)


if __name__ == "__main__":
    main()
