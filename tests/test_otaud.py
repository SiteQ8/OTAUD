"""Runs OTAUD against stand_in.sh, a device that does not exist. No test opens a connection."""

import contextlib
import fcntl
import io
import json
import os
import pathlib
import pty
import re
import struct
import subprocess
import sys
import tempfile
import termios
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "python"))

import common  # noqa: E402
import cve_lookup  # noqa: E402
import dnp3_check  # noqa: E402
import modbus_audit  # noqa: E402
import mqtt_audit  # noqa: E402
import opcua_scan  # noqa: E402
import report_gen  # noqa: E402

DEVICE = "203.0.113.45"


class Run(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.calls = pathlib.Path(self.folder.name, "calls")
        self.calls.touch()

    def otaud(self, *options):
        env = {**os.environ, "OTAUD_REPORTS": self.folder.name, "STAND_IN_CALLS": str(self.calls)}
        done = subprocess.run(["bash", str(ROOT / "tests/stand_in.sh"), *options], env=env, capture_output=True, text=True, timeout=120)
        return done.returncode, done.stdout + done.stderr

    def report(self, kind):
        return max(pathlib.Path(self.folder.name).glob("*." + kind)).read_text(encoding="utf-8")

    def test_a_full_run_reaches_the_end_and_writes_the_report(self):
        code, text = self.otaud("-t", DEVICE)
        self.assertEqual(code, 0, text)
        for part in ("Devices and ports", "Industrial protocols", "Settings and old services", "Controllers and operator screens",
                     "SCADA servers", "Connected devices", "Versions and debug ports", "Six measurements", "IEC 62443-3-3, by hand"):
            self.assertIn(part, text)
        self.assertIn("Modbus answers on port 502", self.report("html"))

    def test_every_module_runs_alone(self):
        for module in ("network_scan", "protocol_audit", "config_audit", "plc_check", "scada_audit", "iot_scan", "firmware_check", "compliance"):
            code, text = self.otaud("-t", DEVICE, "-m", module)
            self.assertEqual(code, 0, module + text)
            self.assertIn("The report is in", text)

    def on_a_terminal(self, columns, *options):
        """What a run prints on a terminal of so many columns"""
        ours, its = pty.openpty()
        fcntl.ioctl(its, termios.TIOCSWINSZ, struct.pack("HHHH", 40, columns, 0, 0))
        env = {**os.environ, "OTAUD_REPORTS": self.folder.name, "STAND_IN_CALLS": str(self.calls)}
        run = subprocess.Popen(["bash", str(ROOT / "tests/stand_in.sh"), *options], env=env, stdin=its, stdout=its, stderr=its)
        os.close(its)
        text = b""
        while True:
            try:
                piece = os.read(ours, 4096)
            except OSError:
                break
            if not piece:
                break
            text += piece
        run.wait(120)
        os.close(ours)
        return re.sub(r"\x1b\[\d+m", "", text.decode()).replace("\r", "").splitlines()

    def test_long_lines_break_at_a_word_on_a_terminal(self):
        lines = self.on_a_terminal(64, "-t", DEVICE, "-m", "config_audit")
        findings = [line for line in lines if re.match(r"  (critical|warning|info|by hand| {9}) ", line)]
        self.assertGreater(len(findings), 5)
        self.assertLessEqual(max(map(len, findings)), 64)
        _, whole = self.otaud("-t", DEVICE, "-m", "config_audit")
        words = lambda text: re.sub(r"\d{8}_\d{6}", "", text).split()  # noqa: E731
        self.assertEqual(words("\n".join(lines)), words(whole))

    def test_nobody_asked_is_not_nobody_answered(self):
        script = 'source "$1/otaud.sh"; source "$1/modules/network_scan.sh"; have() { return 1; }; open_ports() { :; }; makers() { :; }; greetings() { :; }; PART=""; run_network_scan 203.0.113.45'
        said = subprocess.run(["bash", "-c", script, "bash", str(ROOT)], capture_output=True, text=True, timeout=30).stdout
        self.assertIn("was not asked", said)
        self.assertNotIn("Nothing answered", said)

    def test_no_port_is_tried_twice(self):
        self.otaud("-t", DEVICE)
        tried = [line for line in self.calls.read_text().splitlines() if line.startswith("try_port")]
        self.assertEqual(len(tried), len(set(tried)))
        self.assertIn("try_port 1883", tried)
        self.assertNotIn("try_port 502", tried)  # nmap had its answer already

    def test_a_dry_run_sends_nothing(self):
        code, text = self.otaud("-t", DEVICE, "-n")
        self.assertEqual(code, 0)
        self.assertIn("Nothing is sent", text)
        self.assertEqual(self.calls.read_text(), "")
        self.assertEqual(list(pathlib.Path(self.folder.name).glob("*.log")), [])

    def test_passwords_are_tried_only_when_asked(self):
        self.otaud("-t", DEVICE)
        self.assertNotIn(" -u ", self.calls.read_text())
        _, text = self.otaud("-t", DEVICE, "-m", "config_audit", "--passwords")
        self.assertIn("lets admin in with a common password", text)
        self.assertNotIn("1234", text)

    def test_a_range_is_only_for_the_list_of_devices(self):
        self.assertEqual(self.otaud("-t", "203.0.113.0/24", "-m", "network_scan")[0], 0)
        self.assertIn("--max-hostgroup 1 --max-parallelism 1", self.calls.read_text())  # one device after the other
        self.assertEqual(self.otaud("-t", "203.0.113.0/24")[0], 1)

    def test_a_target_cannot_carry_an_option_or_a_command(self):
        for target in ("-oG x", "203.0.113.45; id", "$(id)", ""):
            self.assertEqual(self.otaud("-t", target)[0], 1, target)
        self.assertEqual(self.calls.read_text(), "")

    def test_what_the_device_sends_cannot_act_on_the_terminal_or_the_report(self):
        _, text = self.otaud("-t", DEVICE)
        self.assertNotIn("\x1b", text)
        found = [{"level": "info", "part": "<b>", "text": "<script>alert(1)</script>", "todo": ""}]
        page = report_gen.as_html(found, "<i>", "", report_gen.datetime.now())
        self.assertNotIn("<script>", page)
        self.assertNotIn("<i>", page)

    def test_the_other_formats(self):
        self.otaud("-t", DEVICE, "-s", "compliance", "-c", "all", "-o", "json")
        data = json.loads(self.report("json"))
        self.assertEqual(data["summary"]["hand"], 38)
        self.otaud("-t", DEVICE, "-s", "quick", "-o", "txt")
        self.assertTrue(self.report("txt").startswith("What OTAUD found at " + DEVICE))


class Fake:
    """A device that keeps every packet and answers from a function."""

    target, port, tls = DEVICE, 0, False

    def __init__(self, reply=lambda packet: b""):
        self.sent, self.reply = [], reply

    def ask(self, *packets):
        self.sent += packets
        return self.reply(packets[-1])


class Modbus(unittest.TestCase):
    def test_it_never_sends_a_write(self):
        device = Fake(lambda packet: packet[:7] + packet[7:8] + b"\x02\x00\x01")
        audit = modbus_audit.ModbusAuditor(device)
        audit.units(), audit.functions(1), audit.nameplate(1), audit.registers(1)
        functions = {packet[7] for packet in device.sent}
        self.assertEqual(functions, {0x01, 0x02, 0x03, 0x04, 0x07, 0x08, 0x11, 0x2B})

    def test_the_nameplate(self):
        plate = bytes([0x2B, 0x0E, 1, 1, 0, 0, 2, 0, 4]) + b"Acme" + bytes([1, 3]) + b"P\x1b1"
        audit = modbus_audit.ModbusAuditor(Fake(lambda packet: packet[:7] + plate))
        audit.nameplate(1)
        self.assertEqual([f["text"] for f in audit.findings], ["Vendor: Acme", "Product: P1"])


class Lines(unittest.TestCase):
    """What the Python scripts print, on a terminal and into a file."""

    def shown(self, terminal, columns=60):
        found = common.Findings()
        found.add("critical", "Unit 1 lets anyone read its coils, discrete inputs, holding registers and input registers", "Let only the SCADA servers reach it.")
        out = io.StringIO()
        out.isatty = lambda: terminal
        with mock.patch.object(common.shutil, "get_terminal_size", lambda: os.terminal_size((columns, 20))), contextlib.redirect_stdout(out):
            found.show()
        return out.getvalue()

    def test_a_long_line_breaks_at_a_word_on_a_terminal(self):
        lines = re.sub(r"\x1b\[\d+m", "", self.shown(True)).splitlines()
        self.assertEqual(len(lines), 3)
        self.assertLessEqual(max(map(len, lines)), 60)
        self.assertEqual(" ".join(line[12:] for line in lines[:2]),
                         "Unit 1 lets anyone read its coils, discrete inputs, holding registers and input registers")
        narrow = re.sub(r"\x1b\[\d+m", "", self.shown(True, 46)).splitlines()
        self.assertLessEqual(max(map(len, narrow)), 46)

    def test_a_file_gets_whole_lines_without_colour(self):
        text = self.shown(False)
        self.assertNotIn("\x1b", text)
        self.assertEqual(len(text.splitlines()), 2)


class Others(unittest.TestCase):
    def test_the_dnp3_checksum(self):
        self.assertEqual(dnp3_check.crc(b"123456789"), 0xEA82)
        self.assertEqual(dnp3_check.frame(0xC0, 1, 10).hex(), "056405c001000a00e08c")

    def test_an_mqtt_client_without_a_name(self):
        self.assertEqual(mqtt_audit.connect("ota").hex(), "100f00044d5154540402003c00036f7461")
        audit = mqtt_audit.MQTTAuditor(Fake(lambda packet: b"\x20\x02\x00\x05"))
        self.assertFalse(audit.anonymous())
        self.assertIsNone(mqtt_audit.MQTTAuditor(Fake()).anonymous())

    def test_the_opcua_hello_says_its_own_size(self):
        packet = opcua_scan.hello(DEVICE, 4840)
        self.assertEqual(packet[:4], b"HELF")
        self.assertEqual(int.from_bytes(packet[4:8], "little"), len(packet))

    def test_the_cve_list(self):
        self.assertEqual([c["cve"] for c in cve_lookup.search("schneider m340")], ["CVE-2018-7760", "CVE-2021-22779"])
        self.assertEqual(cve_lookup.search("cve-2019-13945")[0]["severity"], "medium")
        self.assertEqual(len({row[0] for row in cve_lookup.KNOWN}), len(cve_lookup.KNOWN))
        out = io.StringIO()
        with mock.patch.object(sys, "argv", ["x", "-q", "siemens", "--json"]), contextlib.redirect_stdout(out):
            cve_lookup.main()
        self.assertEqual(len(json.loads(out.getvalue())), 2)


if __name__ == "__main__":
    unittest.main()
