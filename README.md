# <img src="gui/mark.svg" width="36" height="36" alt="" align="center"> OTAUD

<!-- film -->
![Ten seconds of OTAUD: one command questions an invented pump controller, and it answers with its maker, its model and the values of the process](gui/flow.gif)

What a controller gives away to anyone who asks it over the network.

**[How it works](https://siteq8.github.io/OTAUD/gui/)** | [بالعربية](#بالعربية)
<!-- /film -->

OTAUD checks one device of a plant from the network, and writes down what it found and what to do about it. It is a set of Bash modules and Python scripts for controllers, operator screens, SCADA servers and connected devices. It reads, and it never writes to a controller.

A run ends with a report. [This one](https://siteq8.github.io/OTAUD/gui/sample.html) is about a pump station that does not exist.

![The first lines of the sample report, with what was found and what to do](docs/screenshots/report.png)

## Before you run it

- Use it only on systems that you own or have written permission to test.
- Tell the control room the hour. Even a gentle check can stop an old controller.
- Try it on a spare of the same model, or while the plant is stopped.

## Run it

```bash
git clone https://github.com/SiteQ8/OTAUD.git
cd OTAUD

./otaud.sh -t 203.0.113.45 -n                    # say what would run, and send nothing
./otaud.sh -t 203.0.113.0/24 -m network_scan     # list the devices of a network
./otaud.sh -t 203.0.113.45                       # every module, on one device
```

It needs Bash 4 and Python 3.8. What it can see depends on what is installed beside them: `nmap`, `curl`, `nc`, `openssl`, `snmpwalk` and `dig`. It says which of them are missing. On Debian or Ubuntu:

```bash
sudo apt install nmap curl netcat-openbsd openssl snmp dnsutils
```

Some questions of `nmap` need root. The report and the log of each run go into `reports/`.

| Option | What it does |
| --- | --- |
| `-t ADDRESS` | One device. A range goes only with `-m network_scan`. |
| `-s TYPE` | `full`, `quick` (network, protocols and IoT) or `compliance` |
| `-m NAME` | One module only |
| `-c NAME` | The questions of `iec62443`, `nist80082`, `nerccip`, `iso27001` or `all` |
| `-p` | Also try common passwords. It can lock an account, so it is off unless you ask. |
| `-o FORMAT` | `html`, `json` or `txt` |
| `-n` | Say what would run, and send nothing |
| `-i` | Choose from a menu |

## What it looks at, and what it sends

Every port is tried once in a run, one after the other, and a web page is read once.

| Module | Looks at | Sends |
| --- | --- | --- |
| `network_scan` | Which devices answer, on which ports, and who made them | A ping, then a connection to each of 47 ports |
| `protocol_audit` | Modbus, DNP3, S7, EtherNet/IP, OPC UA, MQTT, FINS, HART-IP, BACnet and CoAP | A connection to 9 ports and 2 UDP questions. Five of the protocols are then asked for their nameplate. |
| `config_audit` | Web pages, SNMP, Telnet, SSH, FTP, time, DNS and TLS | Page requests, 7 SNMP names, an anonymous FTP login and TLS handshakes |
| `plc_check` | Controllers, operator screens and serial gateways | A connection to 22 ports, and page requests |
| `scada_audit` | SCADA servers, databases, historians and remote access | A connection to the ports they use, and page requests |
| `iot_scan` | Cameras, printers, hubs and message brokers | A connection to the ports they use, and page requests |
| `firmware_check` | Versions that are given away, old ones, and debug ports | Page requests, 1 SNMP question, 2 UDP questions and a connection to 8 debug ports |
| `compliance` | Six measurements, and 38 questions from four standards | 1 SNMP question. In a full run it takes the rest from the checks before it. |

`compliance` does not decide whether a plant complies with anything. It measures six things on one device, then lists what the standard asks you to look at by hand.

## One protocol, closer

```bash
python3 python/modbus_audit.py -t 203.0.113.45
```

| Script | What it tells you |
| --- | --- |
| `modbus_audit.py` | Which units answer, and what they let anyone read |
| `dnp3_check.py` | Which outstation addresses answer a stranger |
| `mqtt_audit.py` | Whether the broker takes anyone |
| `opcua_scan.py` | Whether a server answers, and what to look at in it |
| `cve_lookup.py` | Known flaws of a maker or a model. `-q siemens` searches a short list of its own, and `--online` asks the NVD. |

Add `--json` for something another program can read. `cve_lookup.py` contacts the National Vulnerability Database only with `--online`.

## What it does not do

- It does not write to a device or change a setting, and it uses no exploit. An earlier `modbus_audit.py` did write, so read the [changelog](CHANGELOG.md) if you ran it before.
- It sees one device from one place. What is behind a serial gateway stays hidden.
- A quiet port proves little. A firewall between you and the device gives the same answer.
- Its CVE list is short. The scores are the ones of the National Vulnerability Database, and CISA or the vendor may give another. The versions that are affected and fixed are in the advisory of the vendor.

## Tests

```bash
python3 -m unittest discover -s tests
```

They run every module against a device that does not exist: small scripts in `tests/stand_in/` answer in its place, and no test opens a connection. `tests/sample.sh` writes the sample report the same way.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="gui/about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The chapter on operational technology of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), has a full report on an invented pump station, made with this tool, and the one on offensive security has the table of what each check sends. When a standard changes, I rewrite its questions here first.

OTAUD is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
ماذا تكشف وحدة التحكم لمن يسألها من الشبكة؟

**[شرحها](https://siteq8.github.io/OTAUD/gui/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="gui/about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في فصل أمن الأنظمة الصناعية من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) تقرير كامل عن محطة ضخ مختلقة فحصت بهذه الأداة، ومعه جدول ما يرسله كل فحص، وإذا تغير معيار أعدت صياغة أسئلته هنا أولا.

&rlm;OTAUD من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
