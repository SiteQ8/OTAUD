# Changelog

## Unreleased

**If you used `python/modbus_audit.py` before this, read the next line.** To see whether a controller takes writes, it sent real ones: 0 to coil 0 and 0 to register 0. It said that it did not. It now sends no write at all, and a test keeps it so.

- `--dry-run` sends nothing. It used to leave out only some of the `nmap` commands, and connected to the device all the same.
- A full, a quick and a compliance run reach their end. They used to stop at the first step, and most modules stopped as soon as they found nothing.
- On a terminal every line of a run ends at a word, and a computer with neither `nmap` nor `ping` is told that nobody was asked, not that nobody answered.
- Every port is tried once, one after the other, for two seconds and without sending a byte. `nmap` pauses between questions, finishes one device before the next, and no longer asks for versions.
- Common passwords are tried only with `--passwords`, only on a page that asks for one, and are not printed.
- A range of addresses goes only with `network_scan`. The other checks never worked on one.
- The DNP3 check has the right checksum, so an outstation can answer it. It asks for the status of the link in place of resetting it, and does not broadcast.
- Findings that no check stood behind are now questions to answer by hand: anonymous users and security modes in OPC UA, `$SYS` topics in MQTT, Secure Authentication in DNP3.
- The CVE list lost the entries that named the wrong product, and the version check no longer names a CVE from a web server's header alone.
- The questions follow NIST SP 800-82 Rev. 3 and ISO/IEC 27001:2022.
- The question about spares and backups stands under SR 7.4 of IEC 62443-3-3, not SR 7.2, and the one about shared passwords asks what CIP-007 R5 asks.
- The scores of CVE-2021-22681 and CVE-2017-0144 are the ones of the National Vulnerability Database, and the two flaws in Ignition name version 7 as well.
- The report says what to do beside each finding, and shows what a device sent as plain text. A page title with a script in it used to run in the report.
- On a terminal the Python scripts break a long line at a word, and give the levels the colours that `otaud.sh` gives them.
- The settings file is gone. Nothing read it.
- A new page, in English and Arabic: a Modbus request taken apart byte by byte, what an invented controller answered to each question, and a film of the run they come from. The report has the colours of the page.

## 1.0.0, March 2026

- First version, with eight modules and six Python scripts.
