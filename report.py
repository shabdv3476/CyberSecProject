import sys
import os
import html
import json
import xml.etree.ElementTree as ET
from datetime import datetime


def safe(value):
    return html.escape(str(value))


def parse_scan(xml_file):
    tree = ET.parse(xml_file)
    root = tree.getroot()

    hosts = []

    for host in root.findall("host"):
        status = host.find("status")

        if status is None or status.get("state") != "up":
            continue

        address = "Unknown"

        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                address = addr.get("addr")
                break

        hostname = ""
        hostnames = host.find("hostnames")

        if hostnames is not None:
            name = hostnames.find("hostname")
            if name is not None:
                hostname = name.get("name", "")

        ports = []

        ports_element = host.find("ports")

        if ports_element is not None:
            for port in ports_element.findall("port"):
                state = port.find("state")

                if state is None or state.get("state") != "open":
                    continue

                service = port.find("service")

                service_name = "Unknown"
                product = ""
                version = ""

                if service is not None:
                    service_name = service.get("name", "Unknown")
                    product = service.get("product", "")
                    version = service.get("version", "")

                ports.append({
                    "port": port.get("portid", ""),
                    "protocol": port.get("protocol", ""),
                    "service": service_name,
                    "product": product,
                    "version": version
                })

        hosts.append({
            "address": address,
            "hostname": hostname,
            "ports": ports
        })

    return hosts

def parse_nuclei(json_file):
    results = []
    seen_findings = set()

    if not os.path.exists(json_file):
        return results

    with open(json_file, "r", encoding="utf-8") as file:
        for line in file:
            line = line.strip()

            if not line:
                continue

            try:
                item = json.loads(line)
                info = item.get("info", {})

                finding = {
                    "name": info.get("name", "Unknown"),
                    "severity": info.get("severity", "unknown"),
                    "matched": item.get("matched-at", "N/A"),
                    "template": item.get("template-id", "N/A")
                }

                finding_key = (
                    finding["template"],
                    finding["matched"],
                    finding["name"]
                )

                if finding_key not in seen_findings:
                    seen_findings.add(finding_key)
                    results.append(finding)

            except json.JSONDecodeError:
                continue

    return results


def save_progress_snapshot(hosts, nuclei_results, output_file, target):
    history_dir = os.path.join(
        os.path.dirname(__file__),
        "scans",
        "progress_history"
    )
    os.makedirs(history_dir, exist_ok=True)

    report_name = os.path.basename(output_file)
    snapshot_name = os.path.splitext(report_name)[0] + ".json"
    snapshot_path = os.path.join(history_dir, snapshot_name)

    risk_scores = [
        calculate_host_risk(host, nuclei_results)["score"]
        for host in hosts
    ]

    findings = {}
    for item in nuclei_results:
        finding_key = str(item.get("template", "N/A")) + "|" + str(
            item.get("matched", "N/A")
        )
        findings[finding_key] = {
            "name": item.get("name", "Unknown"),
            "severity": item.get("severity", "unknown"),
            "template": item.get("template", "N/A"),
            "matched": item.get("matched", "N/A")
        }

    open_ports = []
    for host in hosts:
        for port in host.get("ports", []):
            open_ports.append(
                str(host.get("address", "Unknown")) + ":" +
                str(port.get("port", "")) + "/" +
                str(port.get("protocol", ""))
            )

    current_snapshot = {
        "report": report_name,
        "target": target,
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "risk_score": max(risk_scores, default=0),
        "open_ports": sorted(open_ports),
        "findings": findings
    }

    with open(snapshot_path, "w", encoding="utf-8") as file:
        json.dump(current_snapshot, file, indent=4)

    history = []
    for filename in os.listdir(history_dir):
        if not filename.endswith(".json") or filename == snapshot_name:
            continue

        old_path = os.path.join(history_dir, filename)
        try:
            with open(old_path, "r", encoding="utf-8") as file:
                history.append(json.load(file))
        except (json.JSONDecodeError, OSError):
            continue

    history.sort(
        key=lambda item: item.get("generated", ""),
        reverse=True
    )

    return current_snapshot, history


host_rows = ""
port_rows = ""

def calculate_host_risk(host, nuclei_results):
    severity_points = {
        "critical": 40,
        "high": 30,
        "medium": 20,
        "low": 10,
        "info": 2
    }

    score = 0
    reasons = []

    if host["ports"]:
        score += 10
        reasons.append("Open ports detected")

    sensitive_services = {
        "telnet", "ftp", "rsh", "rlogin",
        "vnc", "smb", "redis", "mongodb"
    }

    for port in host["ports"]:
        service = str(port.get("service", "")).lower()
        if service in sensitive_services:
            score += 10
            reasons.append("Potentially sensitive service: " + service)

    for item in nuclei_results:
        severity = str(item.get("severity", "unknown")).lower()
        points = severity_points.get(severity, 0)
        score += points

        if points:
            reasons.append("Nuclei " + severity + " finding")

    score = min(score, 100)

    if score >= 80:
        level = "Critical"
    elif score >= 60:
        level = "High"
    elif score >= 35:
        level = "Medium"
    elif score > 0:
        level = "Low"
    else:
        level = "No Risk Score"

    return {"score": score, "level": level, "reasons": reasons}


def recommend_remediation(port):
    service = str(port.get("service", "")).lower()
    product = str(port.get("product", "")).lower()
    service_text = service + " " + product

    if "telnet" in service_text:
        return "Replace Telnet with SSH. Disable Telnet and restrict remote access."
    elif "ftp" in service_text:
        return "Prefer SFTP or FTPS. Disable anonymous access and restrict permitted users."
    elif "smb" in service_text or "microsoft-ds" in service_text:
        return "Restrict SMB to trusted networks. Disable SMBv1 and apply security updates."
    elif "redis" in service_text:
        return "Bind Redis to trusted interfaces, enable authentication, and block public access."
    elif "mysql" in service_text or "postgres" in service_text:
        return "Restrict database access to approved hosts. Enable strong authentication and updates."
    elif "http" in service_text:
        return "Use HTTPS where applicable. Review exposed routes and keep the web server updated."
    elif "ssh" in service_text:
        return "Use key-based authentication, disable root login, and restrict access to trusted IPs."
    else:
        return "Verify that this service is required. Restrict access with firewall rules and keep it updated."


def create_report(hosts, output_file, target, nuclei_results, network_changes=None, current_snapshot=None, previous_snapshots=None):

    host_rows = ""
    port_rows = ""

    total_ports = sum(len(host["ports"]) for host in hosts)

    generated = datetime.now().strftime("%d-%m-%Y %H:%M:%S")

    rows = ""
    findings = ""

    nuclei_rows = ""

    for item in nuclei_results:
        nuclei_rows += f"""
        <tr>
            <td>{safe(item['name'])}</td>
            <td>{safe(item['severity'].upper())}</td>
            <td>{safe(item['matched'])}</td>
            <td>{safe(item['template'])}</td>
        </tr>
        """

    if not nuclei_rows:
        nuclei_rows = """
        <tr>
            <td colspan="4">No Nuclei findings were recorded.</td>
        </tr>
        """

    network_change_rows = ""

    for change in (network_changes or []):
        network_change_rows += f"""
        <tr>
            <td>{safe(change['type'])}</td>
            <td>{safe(change['host'])}</td>
            <td>{safe(change['details'])}</td>
        </tr>
        """

    if not network_change_rows:
        network_change_rows = """
        <tr>
            <td colspan="3">No network changes detected.</td>
        </tr>
        """

    finding_number = 1

    for host in hosts:
        host_risk = calculate_host_risk(host, nuclei_results)
        host_rows += f"""
        <tr>
            <td>{safe(host['address'])}</td>
            <td>{safe(host['hostname'] or 'N/A')}</td>
            <td>{len(host['ports'])}</td>
            <td>{host_risk['score']}/100</td>
            <td>{safe(host_risk['level'])}</td>
        </tr>
        """

        for port in host["ports"]:
            service_info = (
                f"{port['product']} {port['version']}".strip()
            )

            if not service_info:
                service_info = port["service"]

            port_rows += f"""
            <tr>
                <td>{safe(host['address'])}</td>
                <td>{safe(port['port'])}/{safe(port['protocol'])}</td>
                <td>{safe(port['service'])}</td>
                <td>{safe(service_info)}</td>
            </tr>
            """

            findings += f"""
            <tr>
                <td>{finding_number}</td>
                <td>{safe(host['address'])}:{safe(port['port'])}</td>
                <td>Exposed service: {safe(port['service'])}</td>
                <td>Informational</td>
                <td>Needs Manual Verification</td>
                <td>{safe(recommend_remediation(port))}</td>
            </tr>
            """

            finding_number += 1

    if not hosts:
        host_rows = """
        <tr><td colspan="4">No active hosts or open ports detected.</td></tr>
        """

    if not findings:
        findings = """
        <tr><td colspan="5">No open services were detected.</td></tr>
        """

    total_nuclei_findings = len(nuclei_results)
    total_network_changes = len(network_changes or [])

    host_risk_scores = [
        calculate_host_risk(host, nuclei_results)["score"]
        for host in hosts
    ]

    overall_risk_score = max(host_risk_scores, default=0)

    if overall_risk_score >= 80:
        overall_risk_level = "Critical"
    elif overall_risk_score >= 60:
        overall_risk_level = "High"
    elif overall_risk_score >= 35:
        overall_risk_level = "Medium"
    elif overall_risk_score > 0:
        overall_risk_level = "Low"
    else:
        overall_risk_level = "No Risk Score"

    progress_history = previous_snapshots or []
    progress_current = current_snapshot or {}

    progress_options = "".join(
        f'<option value="{index}">'
        f'{safe(item.get("report", "Previous report"))} '
        f'— {safe(item.get("generated", ""))}</option>'
        for index, item in enumerate(progress_history)
    )

    progress_payload = json.dumps({
        "current": progress_current,
        "history": progress_history
    }).replace("<", "\\\\u003c")

    progress_script = r"""
    <script>
    (function () {
        const dataElement = document.getElementById("progress-data");
        const selector = document.getElementById("baseline-select");
        const tableBody = document.getElementById("progress-table-body");
        const riskSummary = document.getElementById("risk-comparison");

        if (!dataElement || !selector || !tableBody) return;

        const data = JSON.parse(dataElement.textContent);
        const current = data.current || {};
        const history = data.history || [];

        function addCell(row, value) {
            const cell = document.createElement("td");
            cell.textContent = value || "N/A";
            row.appendChild(cell);
        }

        function renderComparison() {
            tableBody.replaceChildren();

            const baseline = history[Number(selector.value)];
            const oldFindings = (baseline && baseline.findings) || {};
            const newFindings = current.findings || {};
            const allKeys = new Set([
                ...Object.keys(oldFindings),
                ...Object.keys(newFindings)
            ]);

            if (!baseline) {
                riskSummary.textContent =
                    "No previous snapshot available. Run another scan to establish a baseline.";
            } else {
                const oldRisk = Number(baseline.risk_score || 0);
                const newRisk = Number(current.risk_score || 0);
                const difference = newRisk - oldRisk;
                const changeText = difference > 0
                    ? " (increased by " + difference + ")"
                    : difference < 0
                    ? " (decreased by " + Math.abs(difference) + ")"
                    : " (no change)";
                riskSummary.textContent =
                    "Risk score: " + oldRisk + " → " + newRisk + changeText;
            }

            if (allKeys.size === 0) {
                const row = document.createElement("tr");
                const cell = document.createElement("td");
                cell.colSpan = 5;
                cell.textContent = baseline
                    ? "No findings in this comparison."
                    : "No findings recorded yet.";
                row.appendChild(cell);
                tableBody.appendChild(row);
                return;
            }

            for (const key of allKeys) {
                const oldItem = oldFindings[key];
                const newItem = newFindings[key];
                const item = newItem || oldItem;

                let status;
                let badgeClass;

                if (!baseline) {
                    status = "Baseline Needed";
                    badgeClass = "";
                } else if (oldItem && !newItem) {
                    status = "Resolved";
                    badgeClass = "progress-resolved";
                } else if (oldItem && newItem) {
                    status = "Pending";
                    badgeClass = "progress-pending";
                } else {
                    status = "Newly Detected";
                    badgeClass = "progress-new";
                }

                const row = document.createElement("tr");
                addCell(row, item.name);
                addCell(row, (item.severity || "unknown").toUpperCase());
                addCell(row, item.matched);
                addCell(row, item.template);

                const statusCell = document.createElement("td");
                const badge = document.createElement("span");
                badge.className = "progress-badge " + badgeClass;
                badge.textContent = status;
                statusCell.appendChild(badge);
                row.appendChild(statusCell);

                tableBody.appendChild(row);
            }
        }

        selector.addEventListener("change", renderComparison);
        renderComparison();
    })();
    </script>
    """

    page = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Network Security Assessment</title>
        <style>
            body {{
                font-family: Arial, sans-serif;
                background: #f4f6f9;
                color: #222;
                margin: 0;
                padding: 30px;
            }}
            h1, h2 {{ color: #12345a; }}
            .card {{
                background: white;
                padding: 20px;
                margin: 15px 0;
                border-radius: 10px;
                box-shadow: 0 2px 8px #ddd;
            }}
            .stats {{
                display: flex;
                gap: 15px;
                flex-wrap: wrap;
            }}
            .stat {{
                background: #eaf2ff;
                padding: 15px;
                border-radius: 8px;
                min-width: 130px;
            }}
            table {{
                width: 100%;
                border-collapse: collapse;
                background: white;
            }}
            th, td {{
                padding: 12px;
                border: 1px solid #ddd;
                text-align: left;
            }}
            th {{
                background: #12345a;
                color: white;
            }}
            .note {{
                color: #555;
                font-size: 14px;
            }}

            .progress-badge {{
                display: inline-block;
                padding: 6px 10px;
                border-radius: 6px;
                font-weight: bold;
                white-space: nowrap;
            }}
            .progress-resolved {{
                background: #dcfce7;
                color: #166534;
            }}
            .progress-pending {{
                background: #fee2e2;
                color: #991b1b;
            }}
            .progress-new {{
                background: #ffedd5;
                color: #9a3412;
            }}
        </style>
    </head>
    <body>
        <h1>Network Security Assessment Report</h1>

        <div class="card">
            <p><b>Target:</b> {safe(target)}</p>
            <p><b>Generated:</b> {safe(generated)}</p>
            <p><b>Assessment:</b> Authorized network reconnaissance</p>
        </div>

        <div class="card">
            <h2>Assessment Summary</h2>
            <div class="stats">
                <div class="stat">
                    <b>Active Hosts</b>
                    <h2>{len(hosts)}</h2>
                </div>
                <div class="stat">
                    <b>Open Services</b>
                    <h2>{total_ports}</h2>
                </div>
                <div class="stat">
                    <b>Nuclei Findings</b>
                    <h2>{total_nuclei_findings}</h2>
                </div>
                <div class="stat">
                    <b>Network Changes</b>
                    <h2>{total_network_changes}</h2>
                </div>
                <div class="stat">
                    <b>Overall Risk</b>
                    <h2>{safe(overall_risk_level)} ({overall_risk_score}/100)</h2>
                </div>
            </div>
        </div>

        <div class="card">
            <h2>Discovered Hosts</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>Open Ports</th>
                    <th>Risk Score</th>
                    <th>Risk Level</th>
                </tr>
                {host_rows}
            </table>
        </div>

        <div class="card">
            <h2>Open Ports and Services</h2>
            <table>
                <tr>
                    <th>Host</th>
                    <th>Port</th>
                    <th>Service</th>
                    <th>Version</th>
                </tr>
                {port_rows}
            </table>
        </div>

        <div class="card">
            <h2>Security Observations</h2>
            <table>
                <tr>
                    <th>No.</th>
                    <th>Host/Port</th>
                    <th>Observation</th>
                    <th>Severity</th>
                    <th>Verification Status</th>
                    <th>Recommendation</th>
                </tr>
                {findings}
            </table>
            <p class="note">
                Open ports are exposure observations, not confirmed vulnerabilities.
                A dedicated vulnerability scanner is required for vulnerability
                detection and validation.
            </p>
        </div>

        <div class="card">
            <h2>Network Changes Since Previous Scan</h2>
            <p>Changes in discovered hosts, ports, and service details.</p>
            <table>
                <tr>
                    <th>Change Type</th>
                    <th>Host</th>
                    <th>Details</th>
                </tr>
                {network_change_rows}
            </table>
        </div>
        <div class="card">
            <h2>Nuclei Misconfiguration and Vulnerability Scan</h2>
            <p>
                Automated observations should be manually verified
                before being treated as vulnerabilities.
            </p>
            <label for="baseline-select"><b>Compare with previous report:</b></label>
            <select id="baseline-select">
                {progress_options}
            </select>
            <p id="risk-comparison" class="note"></p>
            <table>
                <thead>
                    <tr>
                        <th>Finding</th>
                        <th>Severity</th>
                        <th>Matched URL</th>
                        <th>Template ID</th>
                        <th>Progress</th>
                    </tr>
                </thead>
                <tbody id="progress-table-body"></tbody>
            </table>
            <script type="application/json" id="progress-data">{progress_payload}</script>
            {progress_script}
        </div>

        <div class="card">
            <h2>Disclaimer</h2>
            <p>
                This report is generated for authorized security assessment.
                Findings should be manually verified before remediation.
            </p>
        </div>
    </body>
    </html>
    """

    with open(output_file, "w", encoding="utf-8") as file:
        file.write(page)


def detect_network_changes(hosts):
    history_file = os.path.join(
        os.path.dirname(__file__),
        "scans",
        "network_history.json"
    )

    current_snapshot = {}

    for host in hosts:
        address = host.get("address", "Unknown")
        current_snapshot[address] = {
            "hostname": host.get("hostname", ""),
            "ports": {
                str(port.get("port", "")) + "/" + str(port.get("protocol", "")): {
                    "service": port.get("service", "Unknown"),
                    "product": port.get("product", ""),
                    "version": port.get("version", "")
                }
                for port in host.get("ports", [])
            }
        }

    previous_snapshot = {}

    if os.path.exists(history_file):
        try:
            with open(history_file, "r", encoding="utf-8") as file:
                previous_snapshot = json.load(file).get("hosts", {})
        except (json.JSONDecodeError, OSError):
            previous_snapshot = {}

    changes = []

    if not previous_snapshot:
        changes.append({
            "type": "Baseline",
            "host": "All",
            "details": "First scan saved as baseline."
        })
    else:
        for address, current_host in current_snapshot.items():
            if address not in previous_snapshot:
                changes.append({
                    "type": "New Host",
                    "host": address,
                    "details": "New host discovered."
                })
                continue

            old_ports = previous_snapshot[address].get("ports", {})
            new_ports = current_host.get("ports", {})

            for port_key, service_info in new_ports.items():
                if port_key not in old_ports:
                    changes.append({
                        "type": "New Port",
                        "host": address,
                        "details": port_key + " - " + service_info.get("service", "Unknown")
                    })
                elif service_info != old_ports[port_key]:
                    changes.append({
                        "type": "Service Changed",
                        "host": address,
                        "details": port_key + " service details changed."
                    })

            for port_key, service_info in old_ports.items():
                if port_key not in new_ports:
                    changes.append({
                        "type": "Closed Port",
                        "host": address,
                        "details": port_key + " - " + service_info.get("service", "Unknown")
                    })

        for address in previous_snapshot:
            if address not in current_snapshot:
                changes.append({
                    "type": "Host Missing",
                    "host": address,
                    "details": "Previously discovered host not found in current scan."
                })

    os.makedirs(os.path.dirname(history_file), exist_ok=True)

    with open(history_file, "w", encoding="utf-8") as file:
        json.dump({
            "scan_time": datetime.now().isoformat(),
            "hosts": current_snapshot
        }, file, indent=4)

    return changes


def main():
    if len(sys.argv) != 5:
        print("Usage: python3 report.py scan.xml report.html target nuclei.jsonl")
        sys.exit(1)

    xml_file = sys.argv[1]
    output_file = sys.argv[2]
    target = sys.argv[3]
    nuclei_file = sys.argv[4]

    if not os.path.exists(xml_file):
        print("[ERROR] Scan XML file not found.")
        sys.exit(1)

    try:
        hosts = parse_scan(xml_file)
        network_changes = detect_network_changes(hosts)
        nuclei_results = parse_nuclei(nuclei_file)

        current_snapshot, previous_snapshots = save_progress_snapshot(
            hosts,
            nuclei_results,
            output_file,
            target
        )

        create_report(
            hosts,
            output_file,
            target,
            nuclei_results,
            network_changes,
            current_snapshot,
            previous_snapshots
        )

        print("[+] HTML report generated:", output_file)

    except Exception as error:
        print("[ERROR]", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
