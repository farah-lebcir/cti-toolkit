# CTI Toolkit

A collection of lightweight Python tools for Cyber Threat Intelligence operations.
Built as standalone utilities forming a **complete mini CTI pipeline** — from raw threat report to structured intelligence output.

---

## Pipeline Overview

```
Threat report (any .txt file)
        ↓
ioc_parser.py  →  extracted_iocs.csv
        ↓
stix_generator.py  →  bundle.json
        ↓
ioc_decay.py  →  decay_chart.png + flagged_iocs.csv
```

---

## Tools

---

### 1. `ioc_parser/` — IOC Parser

Extracts Indicators of Compromise from any unstructured text file.
Detects: IPv4 addresses, domains, URLs, MD5 / SHA1 / SHA256 hashes, CVE IDs.
Outputs a clean structured CSV ready to use in the next step.

**How to use:**

**Step 1** — Prepare your input text file.
Create a plain `.txt` file containing your threat report.
You can copy-paste from a PDF report, a blog post, a SIEM alert, or any text source.

Example `report.txt`:

```
During the investigation, the following indicators were identified.
The IP address 185.220.101.1 was communicating with internal hosts.
The domain evil-c2.net was used as a command and control server.
The malware hash bd22ac4b395033f89dafb32754e5e156d1c6a01ef11ebd7f9b2dd093ae10a26e
was found on the compromised machine.
The URL http://malware-payload.net/stage2.exe was used for payload delivery.
CVE-2021-44228 was exploited for initial access.
```

> A ready-to-use sample file `sample_report.txt` is included in the `ioc_parser/` folder.

**Step 2** — Run the parser:

```bash
python ioc_parser/ioc_parser.py --input ioc_parser/sample_report.txt
```

To save results as CSV:

```bash
python ioc_parser/ioc_parser.py --input ioc_parser/sample_report.txt --output extracted_iocs.csv
```

**Output:**

```
──────────────────────────────────────────────────
  IOC Extraction Results — 5 indicators found
──────────────────────────────────────────────────

  [IPV4] (1 found)
    • 185.220.101.1

  [DOMAIN] (1 found)
    • evil-c2.net

  [URL] (1 found)
    • http://malware-payload.net/stage2.exe

  [SHA256] (1 found)
    • bd22ac4b395033f89dafb32754e5e156d1c6a01ef11ebd7f9b2dd093ae10a26e

  [CVE] (1 found)
    • CVE-2021-44228
```

---

### 2. `stix_generator/` — STIX 2.1 Bundle Generator

Converts a CSV file of IOCs into a valid STIX 2.1 JSON bundle
that can be imported into any Threat Intelligence Platform.

**How to use:**

**Step 1** — Prepare your CSV file.
Use the output of `ioc_parser.py` or create your own CSV file with this format:

```
type,value,score,feed,first_seen
ip,185.220.101.1,87,abuseipdb,2024-01-15
url,http://evil.com/payload,72,urlhaus,2024-02-01
domain,malware-c2.net,65,misp,2024-01-20
malware,bd22ac4b395033f89dafb32754e5e156d1c6a01ef11ebd7f9b2dd093ae10a26e,95,malwarebazaar,2024-03-01
```

> A ready-to-use sample file `sample_iocs.csv` is included in the `stix_generator/` folder.

**Step 2** — Run the generator:

```bash
python stix_generator/stix_generator.py --input stix_generator/sample_iocs.csv --output bundle.json
```

**Output:** A `bundle.json` file containing a valid STIX 2.1 bundle ready to import into any TIP.

---

### 3. `ioc_decay/` — IOC Decay Calculator

Takes a CSV of real IOCs with their first-seen dates, calculates each IOC's
current reputation score today after time-based decay, flags which ones dropped
below the suspicious threshold, and generates a visual decay chart.

**How to use:**

**Step 1** — Prepare your CSV file (same format as stix_generator input):

```
type,value,score,feed,first_seen
ip,185.220.101.1,87,abuseipdb,2023-01-15
url,http://evil.com/payload,92,urlhaus,2022-06-01
domain,malware-c2.net,75,misp,2024-10-01
malware,bd22ac4b...,95,malwarebazaar,2021-01-01
```

> A ready-to-use sample file `sample_iocs.csv` is included in the `ioc_decay/` folder.

**Step 2** — Run the calculator:

```bash
python ioc_decay/ioc_decay.py --input ioc_decay/sample_iocs.csv
```

To save flagged IOCs and chart:

```bash
python ioc_decay/ioc_decay.py --input ioc_decay/sample_iocs.csv --output flagged.csv --chart decay_chart.png
```

**Output:**

- Terminal table showing original score vs current score vs status
- `decay_chart.png` — visual chart of all IOC scores after decay
- `flagged.csv` — only the IOCs that are still above the suspicious threshold

---

## Requirements

```bash
pip install matplotlib numpy
```

---

## Quick Start — Full Pipeline Example

```bash
# Step 1: Extract IOCs from a threat report
python ioc_parser/ioc_parser.py --input ioc_parser/sample_report.txt --output extracted_iocs.csv

# Step 2: Generate a STIX 2.1 bundle
python stix_generator/stix_generator.py --input extracted_iocs.csv --output bundle.json

# Step 3: Calculate current scores after decay
python ioc_decay/ioc_decay.py --input extracted_iocs.csv --output flagged.csv --chart decay_chart.png
```

---

## Real World Usage — Using Your Own Report

If you have a real threat report (PDF, blog post, SIEM export, email), here is exactly how to use this toolkit on it:

**Step 1** — Extract the text from your report.
Open the PDF → Select all text → Copy → Open Notepad → Paste → Save as `my_report.txt`

**Step 2** — Extract all IOCs from the report:

```bash
python ioc_parser/ioc_parser.py --input my_report.txt --output my_iocs.csv
```

**Step 3** — Open `my_iocs.csv` and fill in the `score`, `feed`, and `first_seen` columns manually,
or leave the default values the parser inserted.

**Step 4** — Generate a STIX 2.1 bundle ready to import into any TIP:

```bash
python stix_generator/stix_generator.py --input my_iocs.csv --output bundle.json
```

**Step 5** — Calculate which IOCs are still active threats today after decay:

```bash
python ioc_decay/ioc_decay.py --input my_iocs.csv --output flagged.csv --chart decay_chart.png
```

**Step 6** — Open `decay_chart.png` to see which indicators are still above the threat threshold,
and `flagged.csv` for the list of still-active IOCs.

---

## References

- Barber et al., _Decaying Indicators of Compromise_, arXiv:1803.11052, 2018
- MITRE STIX 2.1 Specification — https://oasis-open.github.io/cti-documentation/
- MITRE ATT&CK Framework — https://attack.mitre.org

---

## Author

**LEBCIR Farah**  
Telecom & ICT Engineer — Cybersecurity  
ENSTICP, Algeria  
[LinkedIn](https://www.linkedin.com/in/farah-lebcir-80837a276/) · [GitHub](https://github.com/farah-lebcir)
