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

                results.append({
                    "name": info.get("name", "Unknown"),
                    "severity": info.get("severity", "unknown"),
                    "matched": item.get("matched-at", "N/A"),
                    "template": item.get("template-id", "N/A")
                })

            except json.JSONDecodeError:
                continue

    return results


host_rows = ""
port_rows = ""
def create_report(hosts, output_file, target, nuclei_results):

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

    finding_number = 1

    for host in hosts:
        host_rows += f"""
        <tr>
            <td>{safe(host['address'])}</td>
            <td>{safe(host['hostname'] or 'N/A')}</td>
            <td>{len(host['ports'])}</td>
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
                <td>Verify that this service is required.
                Restrict access using firewall rules if necessary.
                Keep the service updated.</td>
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
            </div>
        </div>

        <div class="card">
            <h2>Discovered Hosts</h2>
            <table>
                <tr>
                    <th>IP Address</th>
                    <th>Hostname</th>
                    <th>Open Ports</th>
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
            <h2>Nuclei Misconfiguration and Vulnerability Scan</h2>
            <p>
                Automated observations should be manually verified
                before being treated as vulnerabilities.
            </p>
            <table>
                <tr>
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Matched URL</th>
                    <th>Template ID</th>
                </tr>
                {nuclei_rows}
            </table>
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
        nuclei_results = parse_nuclei(nuclei_file)

        create_report(
            hosts,
            output_file,
            target,
            nuclei_results
        )

        print("[+] HTML report generated:", output_file)

    except Exception as error:
        print("[ERROR]", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
