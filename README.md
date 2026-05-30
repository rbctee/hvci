# Microsoft HVCI Vulnerable Driver Blocklist Downloader & Parser

A simple Python script to retrieve, parse, and query Microsoft's Hypervisor-Protected Code Integrity (HVCI) and Windows Defender Application Control (WDAC) Vulnerable Driver Blocklist.

## Overview

Starting from Windows 10, Microsoft maintains a vulnerable driver blocklist to prevent known vulnerable drivers from being loaded by the Windows kernel under HVCI/WDAC policies. This script automates the acquisition of this blocklist, parses the XML-based *Code Integrity Policy* (CIP) structure, and provides structured data access so you can easily analyze it.

## Quick Start

The script requires Python 3.6 or later and relies entirely on the standard library, so there's no need to install additional dependencies.

### 1. Retrieve and Display Policy Summary

Fetch the latest policy from Microsoft and shows some metrics about the blocked drivers/signers:

```bash
python parser.py --summary-only
```

### 2. Query the Policy for a Specific Driver

Filter the policy entries by a query string (for example `capcom`):

```bash
python parser.py --search capcom
```

### 3. Print Complete Dataset

Output all parsed blocklist elements without CLI-based visual truncation:

```bash
python parser.py --all
```

---

## Command-Line Interface Reference

```text
usage: parser.py [-h] [-u URL] [-f FILE] [-o OUTPUT] [--format {text,json,csv}] [-s SEARCH] [--summary-only] [-a] [--no-color]

Download and parse Microsoft's Vulnerable Driver Blocklist (HVCI).

options:
  -h, --help            show this help message and exit
  -u, --url URL         URL to download the blocklist ZIP from (default: https://aka.ms/VulnerableDriverBlockList)
  -f, --file FILE       Path to a local ZIP file or extracted DriverPolicy_Enforced.xml file
  -o, --output OUTPUT   Path to save the parsed output file (uses --format to determine format if no extension matched)
  --format {text,json,csv}
                        Output format to use (default: text)
  -s, --search SEARCH   Search query to filter drivers, hashes, or signers
  --summary-only        Display only the summary statistics
  -a, --all             Show all items in text mode (disables truncation)
  --no-color            Disable ANSI color codes in terminal output
```

---

## Technical Examples

### Offline Parsing of Local Policy

Parse a pre-downloaded policy XML or raw ZIP file:

```bash
python parser.py -f DriverPolicy_Enforced.xml --summary-only

# Or parse directly from the ZIP container:
python parser.py -f VulnerableDriverBlockList.zip --search sha256
```

### Structured Data Export

Export the parsed data for external analysis or SIEM integration:

**JSON Export:**

```bash
python parser.py -o blocklist.json
```

**CSV Export:**

```bash
python parser.py -o blocklist.csv
```

### Scripted Execution (Disable Terminal Formatting)

Suppress ANSI terminal colors if needed:

```bash
python parser.py --no-color
```

---

## How it works

The parser decodes the `urn:schemas-microsoft-com:sipolicy` XML namespace within the blocklist policy:

1. **Denied Signers:** Extracts digital certificate publishers (`CertPublisher`), root certificates (`CertRoot`), and OEM IDs that Microsoft has blacklisted. If applicable, it associates these with specific `FileAttrib` constraints.
2. **File Rules (Deny Hash/Version):** Decodes explicit block rules targeting driver binaries based on:
   - cryptographic hashes (`SHA-256`, `SHA-1`, including Authenticode page hashes)
   - filenames
   - version ranges (`MinimumFileVersion` to `MaximumFileVersion`)
