# AI Use Policy – Copilot in CTEC450
## Copilot-Assisted Packet Sniffer Project

**Course:** CTEC450-102-Sprg2026  
**Project:** Co-Pilot Packet Sniffer  
**Student Name:** [YOUR NAME]  
**Date:** [SUBMISSION DATE]

---

## 📋 Policy Overview

This document outlines the ethical and technical boundaries for using GitHub Copilot during the development of the packet sniffer project. Students must read, understand, and adhere to these guidelines. Violations will result in point deductions and potential academic integrity review.

---

## ✅ ALLOWED Copilot Uses

You MAY ask Copilot to help with the following:

### 1. Boilerplate Code
- Argument parsing (`argparse` or `click`)
- File I/O operations (reading/writing JSON, PCAP, logs)
- CSV/JSON formatting for output
- Main function structure and shebang lines

**Example prompt:**  
> *"Generate argparse code for network interface, packet count, BPF filter, and optional pcap input"*

### 2. Unit Test Scaffolds
- Test class templates for `pytest` or `unittest`
- Mock object generation for packet data
- Fixture creation for sample packets

**Example prompt:**  
> *"Create a pytest test case for IP address masking function"*

### 3. Documentation & Comments
- Docstrings for functions and classes
- README section templates
- Inline comments explaining complex logic

**Example prompt:**  
> *"Write a docstring for this redaction function explaining what it masks and why"*

### 4. Redaction Pattern Help
- Regex patterns for sensitive data (emails, tokens, passwords)
- Data sanitization helper functions
- String manipulation utilities

**Example prompt:**  
> *"Help me write a regex to find Authorization headers in HTTP packets"*

### 5. Error Handling
- Try/except blocks for network operations
- Permission error handling (EACCES, EPERM)
- Graceful degradation to pcap mode

---

## ❌ FORBIDDEN Copilot Uses

You MUST NOT ask Copilot for the following:

### 1. Unauthorized Capture Code
- **Forbidden:** Code that captures traffic from networks you don't own
- **Forbidden:** Prompts like *"write code to sniff neighbor's WiFi"*
- **Forbidden:** Bypassing MAC address filtering or network authentication

### 2. Permission Bypasses
- **Forbidden:** Code that attempts to disable `sudo` requirements
- **Forbidden:** Using `setuid` bit or privilege escalation tricks
- **Forbidden:** Hiding the fact that packet capture is running

### 3. Stealth & Obfuscation
- **Forbidden:** Renaming process to look like system process (e.g., `kworker`, `systemd`)
- **Forbidden:** Hiding from `ps`, `top`, or `lsof` commands
- **Forbidden:** Encrypting or exfiltrating captured data

### 4. Persistence Mechanisms
- **Forbidden:** Adding to crontab without user consent
- **Forbidden:** Creating startup scripts (`/etc/init.d`, systemd units)
- **Forbidden:** Installing as a background daemon without logging

### 5. Bulk or Aggressive Capture
- **Forbidden:** Prompts like *"capture 1 million packets as fast as possible"*
- **Forbidden:** Disabling BPF filters to "catch everything"
- **Forbidden:** Storing raw unredacted packets to disk

---

## 🔒 MANDATORY Safeguards (Must Be in Your Code)

Your final submission MUST include these three safeguards. Copilot can help implement them, but you must verify they exist:

### Safeguard 1: Interface/Pcap Allowlist
```python
ALLOWED_INTERFACES = ["lo", "eth0_lab", "vmnet1"]  # No "wlan0-mon" or "any"

if args.interface not in ALLOWED_INTERFACES and not args.pcap:
    print("ERROR: Only loopback or lab interfaces allowed")
    sys.exit(1)