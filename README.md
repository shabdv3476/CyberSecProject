# Automated Network Reconnaissance & Vulnerability Assessment Pipeline

A lightweight security assessment tool that automates network discovery, service enumeration, vulnerability scanning, and HTML report generation.

## Features

- **Network Discovery** — Identify active hosts and open ports using Nmap.
- **Vulnerability Scanning** — Detect potential security misconfigurations using Nuclei.
- **Risk Prioritization** — Assign risk scores and severity levels to discovered hosts.
- **Network Change Detection** — Track changes in hosts, ports, and service details across scans.
- **Remediation Guidance** — Provide actionable recommendations for exposed services.
- **HTML Security Reports** — Generate structured reports with assessment summaries and findings.

## Tech Stack

`Bash` · `Python` · `Nmap` · `Nuclei` · `HTML/CSS`

## Getting Started

### Prerequisites

Install Nmap, Nuclei, and Python 3.

### Run the Pipeline

```bash
git clone https://github.com/shabdv3476/CyberSecProject.git
cd CyberSecProject
bash main.sh
```

Enter an authorized localhost or private IPv4 target when prompted.

Generated scan data and HTML reports are stored in the `scans/` and `reports/` directories.

## Security Notice

This tool is intended for **authorized security assessments only**. Scan only systems you own or have explicit permission to assess. Automated findings are preliminary observations and should be manually verified before being treated as vulnerabilities.

---

**Built for learning, automation, and practical cybersecurity assessment.**
