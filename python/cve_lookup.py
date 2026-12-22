#!/usr/bin/env python3
"""OTAUD: looks a vendor, a product or a CVE number up.

It has a short list of its own for a plant that is cut off from the internet, and asks the National Vulnerability
Database when you add --online. The list is a start and not a complete one, and it has no fixed versions in it:
those are in the advisory of the vendor. The scores are the ones the database gives. CISA or the vendor may give
another.
"""

import argparse
import json
import sys
import urllib.parse
import urllib.request

NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# CVE, vendor, product, CVSS base score, what it is
KNOWN = [
    ("CVE-2021-22681", "Rockwell Automation", "Logix controllers and Studio 5000", 9.8,
     "The key that proves a controller is talking to its own software can be taken from the software, and used to pass for it"),
    ("CVE-2023-3595", "Rockwell Automation", "1756-EN2 and 1756-EN3 communication modules", 9.8,
     "A crafted CIP message runs code in the module and can stay there"),
    ("CVE-2023-3596", "Rockwell Automation", "1756-EN4 communication modules", 7.5,
     "A crafted CIP message stops the module"),
    ("CVE-2019-13945", "Siemens", "S7-1200 and S7-200 SMART", 6.8,
     "A service mode from the factory is open to anyone who can touch the device while it starts"),
    ("CVE-2023-28489", "Siemens", "SICAM A8000 CP-8031 and CP-8050", 9.8,
     "Commands can be run through the web server when remote operation is turned on"),
    ("CVE-2021-22779", "Schneider Electric", "Modicon M340 and M580", 9.1,
     "Somebody on the network can get past the login of the controller by imitating its software"),
    ("CVE-2018-7760", "Schneider Electric", "Modicon M340, Premium and Quantum", 9.8,
     "Requests to the web server of the controller pass its authorization"),
    ("CVE-2020-12007", "ICONICS and Mitsubishi Electric", "GENESIS64 and MC Works64", 9.8,
     "A crafted packet runs code on the server"),
    ("CVE-2020-10644", "Inductive Automation", "Ignition 7 and 8", 7.5,
     "The gateway takes apart data from a stranger without checking it"),
    ("CVE-2020-12004", "Inductive Automation", "Ignition 7 and 8", 7.5,
     "The gateway answers questions without asking who is there"),
    ("CVE-2020-25198", "Moxa", "NPort IAW5000A-I/O", 8.8,
     "A session of the web page can be taken over"),
    ("CVE-2020-25078", "D-Link", "DCS-2530L and DCS-2670L cameras", 7.5,
     "The camera gives its administrator password to anyone who asks for it"),
    ("CVE-2017-0144", "Microsoft", "Windows with SMB version 1", 8.8,
     "EternalBlue. Old operator stations that were never updated still have it"),
    ("CVE-2022-30190", "Microsoft", "Windows support diagnostic tool", 7.8,
     "Follina. An opened document runs a program"),
    ("CVE-2023-21554", "Microsoft", "Windows message queuing, port 1801", 9.8,
     "A crafted packet runs code on the server"),
    ("CVE-2021-44228", "Apache", "Log4j 2, inside many Java servers", 10.0,
     "Log4Shell. A line of text that gets logged runs code"),
    ("CVE-2023-46604", "Apache", "ActiveMQ", 9.8,
     "A crafted message runs code on the broker"),
    ("CVE-2022-22965", "VMware", "Spring Framework, inside Java servers", 9.8,
     "Spring4Shell. A crafted request runs code"),
]


def severity(score):
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


def entry(cve, vendor, product, score, text):
    return {"cve": cve, "vendor": vendor, "product": product, "cvss": score, "severity": severity(score), "description": text}


def search(query):
    words = query.lower().split()
    found = [entry(*row) for row in KNOWN if all(w in " ".join(map(str, row)).lower() for w in words)]
    return sorted(found, key=lambda c: -c["cvss"])


def ask_nvd(query, key=None):
    """Ten answers of the National Vulnerability Database. The query leaves your network."""
    url = NVD + "?" + urllib.parse.urlencode({"keywordSearch": query, "resultsPerPage": 10})
    request = urllib.request.Request(url, headers={"User-Agent": "OTAUD", **({"apiKey": key} if key else {})})
    with urllib.request.urlopen(request, timeout=15) as answer:
        data = json.load(answer)
    found = []
    for item in data.get("vulnerabilities", []):
        cve = item["cve"]
        text = next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), "")
        metrics = cve.get("metrics", {})
        score = next((metrics[m][0]["cvssData"]["baseScore"]
                      for m in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2") if metrics.get(m)), 0)
        found.append(entry(cve["id"], "", "", score, text[:300]))
    return found


def main():
    parser = argparse.ArgumentParser(description="Looks a vendor, a product or a CVE number up.")
    parser.add_argument("--query", "-q", required=True, help="a vendor, a product or a CVE number")
    parser.add_argument("--severity", "-s", type=str.lower, choices=["critical", "high", "medium", "low"])
    parser.add_argument("--online", action="store_true", help="also ask the National Vulnerability Database")
    parser.add_argument("--api-key", help="your NVD key, for more questions in less time")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    found = search(args.query)
    if args.online:
        try:
            known = {c["cve"] for c in found}
            found += [c for c in ask_nvd(args.query, args.api_key) if c["cve"] not in known]
        except (OSError, ValueError, KeyError) as problem:
            print(f"The database did not answer: {problem}", file=sys.stderr)
    if args.severity:
        found = [c for c in found if c["severity"] == args.severity]

    if args.json:
        print(json.dumps(found, indent=2, ensure_ascii=False))
        return
    if not found:
        print("Nothing in the list." + ("" if args.online else " Add --online to ask the National Vulnerability Database."))
        return
    for c in found:
        who = f"{c['vendor']}, {c['product']}" if c["vendor"] else ""
        print(f"\n{c['cve']}  {c['cvss']}, {c['severity']}  {who}\n  {c['description']}")
    print("\nThe version that is fixed is in the advisory of the vendor.")


if __name__ == "__main__":
    main()
