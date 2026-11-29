#!/bin/bash

set -u

PROJECT_DIR="$(cd "$(dirname "$0")" && pwd)"
SCAN_DIR="$PROJECT_DIR/scans"
REPORT_DIR="$PROJECT_DIR/reports"

mkdir -p "$SCAN_DIR" "$REPORT_DIR"

echo "=========================================="
echo " Automated Network Security Assessment"
echo "=========================================="
echo

if ! command -v nmap >/dev/null 2>&1; then
    echo "[ERROR] Nmap is not installed or not in PATH."
    exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
    echo "[ERROR] Python 3 is not installed."
    exit 1
fi

read -r -p "Enter authorized target IP (localhost/private IP): " TARGET

# Allow localhost and private IPv4 addresses only.
python3 - "$TARGET" <<'PY'
import ipaddress
import sys

target = sys.argv[1]

if target == "localhost":
    sys.exit(0)

try:
    ip = ipaddress.ip_address(target)
except ValueError:
    print("[ERROR] Enter a valid IPv4 address or localhost.")
    sys.exit(1)

if ip.version != 4 or not (
    ip.is_loopback or ip.is_private
):
    print("[ERROR] Only localhost/private IPv4 targets are allowed.")
    sys.exit(1)
PY

if [ $? -ne 0 ]; then
    exit 1
fi

echo
echo "Target: $TARGET"
echo "Use only systems you own or have permission to test."
read -r -p "Do you have authorization? (yes/no): " AUTH

if [ "$AUTH" != "yes" ]; then
    echo "Assessment cancelled."
    exit 0
fi

TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
SCAN_XML="$SCAN_DIR/scan_$TIMESTAMP.xml"
REPORT_HTML="$REPORT_DIR/report_$TIMESTAMP.html"
DISCOVERY_XML="$SCAN_DIR/discovery_$TIMESTAMP.xml"
SCAN_XML="$SCAN_DIR/scan_$TIMESTAMP.xml"
REPORT_HTML="$REPORT_DIR/report_$TIMESTAMP.html"
NUCLEI_JSON="$SCAN_DIR/nuclei_$TIMESTAMP.jsonl"

echo "[3/4] Processing scan results..."echo
echo "[1/4] Host discovery..."
nmap -sn -T3 -oX "$DISCOVERY_XML" "$TARGET"

echo
echo "[2/4] Port and service enumeration..."
nmap -sV --top-ports 100 -T3 -oX "$SCAN_XML" "$TARGET"

echo
echo "[3/5] Running Nuclei vulnerability and misconfiguration scan..."

if command -v nuclei >/dev/null 2>&1; then
    nuclei -u "http://$TARGET:5000" \
        -tags misconfig,exposure \
        -jsonl \
        -o "$NUCLEI_JSON" \
        -silent

    echo "[+] Nuclei scan completed."
else
    echo "[!] Nuclei not installed. Skipping Nuclei scan."
    touch "$NUCLEI_JSON"
fi

echo
echo "[4/5] Processing scan results..."

echo
echo "[5/5] Generating security report..."

echo
echo "[4/4] Generating security report..."
python3 "$PROJECT_DIR/report.py" "$SCAN_XML" "$REPORT_HTML" "$TARGET" "$NUCLEI_JSON"

if [ $? -eq 0 ]; then
    echo
    echo "=========================================="
    echo "Assessment completed successfully!"
    echo "Report: $REPORT_HTML"
    echo "=========================================="
    open "$REPORT_HTML"
else
    echo "[ERROR] Report generation failed."
    exit 1
fi
