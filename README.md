<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="gui/about/logo-dark.svg">
    <img src="gui/about/logo.svg" height="84" alt="OTAUD">
  </picture>
</p>
<!-- /logo -->

# OTAUD

OTAUD checks one device of a plant from the network, and writes down what it found and what to do about it. It is a set of Bash modules and Python scripts for controllers, operator screens, SCADA servers and connected devices. It reads, and it never writes to a controller.

**[See a sample report](https://siteq8.github.io/OTAUD/gui/)** of a pump station that does not exist.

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
| `-p` | Also try well known passwords. It can lock an account, so it is off unless you ask. |
| `-o FORMAT` | `html`, `json` or `txt` |
| `-n` | Say what would run, and send nothing |
| `-i` | Choose from a menu |

## What it looks at, and what it sends

Every port is tried once in a run, one after the other, and a web page is read once.

| Module | Looks at | Sends |
| --- | --- | --- |
| `network_scan` | Which devices answer, on which ports, and who made them | A ping, then a connection to each of 47 ports |
| `protocol_audit` | Modbus, DNP3, S7, EtherNet/IP, OPC UA, MQTT, FINS, HART-IP, BACnet and CoAP | A connection to 9 ports and two UDP questions. Five of the protocols are then asked for their nameplate. |
| `config_audit` | Web pages, SNMP, Telnet, SSH, FTP, time, DNS and TLS | Page requests, 7 SNMP names, an anonymous FTP sign in and TLS handshakes |
| `plc_check` | Controllers, operator screens and serial gateways | A connection to 22 ports, and page requests |
| `scada_audit` | SCADA servers, databases, historians and remote access | A connection to the ports they use, and page requests |
| `iot_scan` | Cameras, printers, hubs and message brokers | A connection to the ports they use, and page requests |
| `firmware_check` | Versions that are given away, old ones, and debug ports | Page requests, one SNMP question, two UDP questions and a connection to 8 debug ports |
| `compliance` | Six measurements, and 38 questions from four standards | One SNMP question. In a full run it takes the rest from the checks before it. |

`compliance` does not decide whether a plant complies with anything. It measures six things on one device, then lists what the standard asks you to look at by hand.

## One protocol, closer

```bash
python3 python/modbus_audit.py -t 203.0.113.45      # which units answer, and what they let anyone read
python3 python/dnp3_check.py -t 203.0.113.45        # which outstation addresses answer a stranger
python3 python/mqtt_audit.py -t 203.0.113.45        # whether the broker takes anyone
python3 python/opcua_scan.py -t 203.0.113.45        # whether a server answers, and what to look at in it
python3 python/cve_lookup.py -q siemens             # a short list of its own, or the NVD with --online
```

Add `--json` for something another program can read. `cve_lookup.py` contacts the National Vulnerability Database only with `--online`.

## What it does not do

- It does not write to a device or change a setting, and it uses no exploit.
- It sees one device from one place. What is behind a serial gateway stays hidden.
- A quiet port proves little. A firewall between you and the device gives the same answer.
- Its CVE list is short. The scores are the ones of the National Vulnerability Database, and CISA or the vendor may give another. The versions that are affected and fixed are in the advisory of the vendor.

## Tests

```bash
python3 -m unittest discover -s tests
```

They run every module against a device that does not exist: small scripts in `tests/stand_in/` answer in its place, and no test opens a connection. `tests/sample.sh` writes the sample report the same way.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="gui/about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

OTAUD is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). The questions are rewritten with every new edition of IEC 62443 and the other standards the tool asks about, and they point to the clauses whose explanation in the book has to change. It adds:

- 38 questions from IEC 62443, NIST SP 800-82, NERC CIP and ISO 27001 that an operator can answer (chapter 4, Laws, Regulations, and Standards)
- A full report on a made-up pump station, where every line says what was found and what to do (chapter 14, Critical Infrastructure and Operational Technology)
- What each check sends to the device, so that whoever permits it knows what they are permitting (chapter 20, Offensive Security and Assurance)

The [About page](https://siteq8.github.io/OTAUD/gui/about/) shows where each of these lands in the book.

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="gui/about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

أداة من سطر الأوامر تفحص جهازا واحدا في المصنع عبر الشبكة، فتبين ما يجيب من الخدمات الصناعية وما بقي من الخدمات القديمة وما العمل في كل منها، وهي لمن يؤمن المصنع ومعه إذن بفحصه.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تعاد صياغة الأسئلة مع كل طبعة جديدة من IEC 62443 وغيره من المعايير التي تسأل عنها الأداة، فتدل على البنود التي يحتاج شرحها في الكتاب إلى تعديل.

- 38 سؤالا من IEC 62443 وNIST SP 800-82 وNERC CIP وISO 27001 يجيب عنها مشغل المصنع نفسه (الفصل 4، الحوكمة والسياسات والأطر والامتثال)
- تقرير فحص كامل لمحطة ضخ متخيلة، في كل سطر منه ما وجد وما العمل (الفصل 12، أمن الأنظمة الصناعية وإنترنت الأشياء)
- ما يرسله كل فحص إلى الجهاز، ليعرف من يأذن بالفحص ما الذي يأذن به (الفصل 12، أمن الأنظمة الصناعية وإنترنت الأشياء)

في [صفحة عن الأداة](https://siteq8.github.io/OTAUD/gui/about/ar/) موضع كل إضافة من فصول الكتاب.

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
