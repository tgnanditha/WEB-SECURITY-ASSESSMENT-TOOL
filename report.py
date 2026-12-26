
import os
import html
import json
from datetime import datetime
from scanner import run_scan

TARGET_URL = "http://127.0.0.1:5055"

REPORT_DIR = "reports"
REPORT_FILE = os.path.join(REPORT_DIR, "security_assessment_report.html")
HISTORY_FILE = os.path.join(REPORT_DIR, "scan_history.json")


def load_history():
    """Load previously saved scan records."""
    if not os.path.exists(HISTORY_FILE):
        return []

    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as file:
            data = json.load(file)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        print("[!] Could not read scan history.")
        return []


def save_history(history):
    """Save scan history safely."""
    os.makedirs(REPORT_DIR, exist_ok=True)

    temp_file = HISTORY_FILE + ".tmp"

    with open(temp_file, "w", encoding="utf-8") as file:
        json.dump(history, file, indent=4)

    os.replace(temp_file, HISTORY_FILE)


def finding_key(finding):
    """Create a consistent identifier for a finding."""
    return str(finding.get("title", "")).strip().lower()


def compare_scans(current, previous):
    """Compare two scans and identify changes."""

    if previous is None:
        return {
            "new": [],
            "resolved": [],
            "changed": []
        }

    old_findings = {
        finding_key(item): item
        for item in previous.get("findings", [])
    }

    new_findings = {
        finding_key(item): item
        for item in current
    }

    newly_detected = [
        item for key, item in new_findings.items()
        if key not in old_findings
    ]

    resolved = [
        item for key, item in old_findings.items()
        if key not in new_findings
    ]

    changed = []

    for key, item in new_findings.items():
        if key in old_findings:
            old_severity = old_findings[key].get("severity", "")
            new_severity = item.get("severity", "")

            if old_severity.lower() != new_severity.lower():
                changed.append({
                    "title": item.get("title", ""),
                    "old": old_severity,
                    "new": new_severity
                })

    return {
        "new": newly_detected,
        "resolved": resolved,
        "changed": changed
    }


def generate_report(findings):

    os.makedirs(REPORT_DIR, exist_ok=True)

    # Load previous scan records
    history = load_history()

    previous = history[-1] if history else None

    # Compare current and previous scans
    comparison = compare_scans(findings, previous)

    # Current scan information
    now = datetime.now()
    date = now.strftime("%d %B %Y")
    timestamp = now.strftime("%H:%M:%S")

    total = len(findings)

    high = sum(
        item["severity"].lower() == "high"
        for item in findings
    )

    medium = sum(
        item["severity"].lower() == "medium"
        for item in findings
    )

    low = sum(
        item["severity"].lower() == "low"
        for item in findings
    )

    # Create current scan record
    current_scan = {
        "timestamp": now.isoformat(timespec="seconds"),
        "target": TARGET_URL,
        "total": total,
        "high": high,
        "medium": medium,
        "low": low,
        "findings": findings
    }

    # Save scan history
    history.append(current_scan)
    save_history(history)

    # Generate findings table
    rows = ""

    for number, item in enumerate(findings, start=1):

        severity = str(item["severity"]).lower()

        rows += f"""
        <tr>
            <td>{number}</td>
            <td>{html.escape(str(item['title']))}</td>
            <td>
                <span class="severity {html.escape(severity)}">
                    {html.escape(str(item['severity']))}
                </span>
            </td>
            <td>{html.escape(str(item['evidence']))}</td>
            <td>{html.escape(str(item['recommendation']))}</td>
        </tr>
        """

    if not rows:
        rows = """
        <tr>
            <td colspan="5" class="no-findings">
                No security findings detected.
            </td>
        </tr>
        """

    # Comparison tables
    def comparison_rows(items, kind):

        if not items:
            return f"""
            <tr>
                <td colspan="2">No {kind.lower()} detected.</td>
            </tr>
            """

        result = ""

        for item in items:

            title = item.get("title", "")

            if kind == "Severity Changes":
                detail = (
                    f"{item['old']} → {item['new']}"
                )
            else:
                detail = item.get("severity", "")

            result += f"""
            <tr>
                <td>{html.escape(str(title))}</td>
                <td>{html.escape(str(detail))}</td>
            </tr>
            """

        return result

    new_rows = comparison_rows(
        comparison["new"], "New Findings"
    )

    resolved_rows = comparison_rows(
        comparison["resolved"], "Resolved Findings"
    )

    changed_rows = comparison_rows(
        comparison["changed"], "Severity Changes"
    )

    # Previous scan information
    if previous:

        previous_total = previous.get("total", 0)
        previous_time = previous.get("timestamp", "Unknown")

        previous_label = html.escape(
            str(previous_time).replace("T", " ")
        )

        comparison_status = "Previous scan comparison available"

    else:

        previous_total = 0
        previous_label = "No previous scan available"

        comparison_status = (
            "First scan recorded. Future scans will be compared."
        )

    # Scan history table
    history_rows = ""

    for number, record in enumerate(
        reversed(history[-10:]), start=1
    ):

        scan_time = str(
            record.get("timestamp", "Unknown")
        ).replace("T", " ")

        history_rows += f"""
        <tr>
            <td>{number}</td>
            <td>{html.escape(scan_time)}</td>
            <td>{record.get('total', 0)}</td>
            <td>{record.get('high', 0)}</td>
            <td>{record.get('medium', 0)}</td>
            <td>{record.get('low', 0)}</td>
        </tr>
        """

    # Severity distribution
    def percentage(value):
        return (value / total * 100) if total else 0

    high_width = percentage(high)
    medium_width = percentage(medium)
    low_width = percentage(low)

    status = (
        "No findings detected"
        if total == 0
        else "Security findings detected"
    )

    # Dashboard HTML
    report = f"""
<!DOCTYPE html>
<html lang="en">

<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">

<title>Web Security Assessment Dashboard</title>

<style>

* {{
    box-sizing: border-box;
}}

body {{
    margin: 0;
    font-family: Arial, sans-serif;
    background: #eef2f7;
    color: #253247;
}}

.header {{
    background: linear-gradient(120deg, #102b46, #174c70);
    color: white;
    padding: 35px 5%;
}}

.header h1 {{
    margin: 0;
    font-size: 30px;
}}

.header p {{
    color: #c9d9e8;
}}

.container {{
    max-width: 1450px;
    margin: auto;
    padding: 30px 5%;
}}

.top-info {{
    display: flex;
    flex-wrap: wrap;
    gap: 20px;
    margin-bottom: 25px;
}}

.info-box {{
    background: white;
    padding: 18px;
    border-radius: 10px;
    flex: 1;
    min-width: 220px;
    box-shadow: 0 2px 8px #dce3ec;
}}

.info-box small {{
    color: #718096;
}}

.info-box p {{
    font-weight: bold;
    overflow-wrap: anywhere;
}}

h2 {{
    margin-top: 35px;
    color: #173b59;
}}

.cards {{
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 18px;
}}

.card {{
    background: white;
    padding: 23px;
    border-radius: 12px;
    box-shadow: 0 3px 10px #dce3ec;
    border-top: 4px solid #2875a5;
}}

.card h3 {{
    font-size: 32px;
    margin: 5px 0;
}}

.card p {{
    color: #65758b;
}}

.chart-box {{
    background: white;
    padding: 25px;
    border-radius: 12px;
    margin-top: 20px;
    box-shadow: 0 3px 10px #dce3ec;
}}

.bar-row {{
    margin: 18px 0;
}}

.bar-label {{
    display: flex;
    justify-content: space-between;
    margin-bottom: 8px;
    font-weight: bold;
}}

.bar-bg {{
    height: 13px;
    background: #e7edf3;
    border-radius: 10px;
    overflow: hidden;
}}

.bar {{
    height: 100%;
    border-radius: 10px;
}}

.high-bar {{ background: #dc4545; }}
.medium-bar {{ background: #e9a52c; }}
.low-bar {{ background: #319b69; }}

.table-container {{
    overflow-x: auto;
    background: white;
    border-radius: 10px;
    margin-top: 18px;
    box-shadow: 0 3px 10px #dce3ec;
}}

table {{
    width: 100%;
    border-collapse: collapse;
    min-width: 650px;
}}

th {{
    background: #153b59;
    color: white;
    text-align: left;
    padding: 16px;
}}

td {{
    padding: 15px;
    border-bottom: 1px solid #e4eaf0;
    line-height: 1.5;
}}

.severity {{
    font-weight: bold;
    padding: 6px 10px;
    border-radius: 5px;
}}

.high {{
    color: #b42323;
    background: #fde8e8;
}}

.medium {{
    color: #996300;
    background: #fff2d6;
}}

.low {{
    color: #197346;
    background: #e1f5e9;
}}

.no-findings {{
    text-align: center;
    color: #197346;
    font-weight: bold;
    padding: 30px;
}}

.status {{
    background: #e0f4e9;
    color: #187344;
    display: inline-block;
    padding: 10px 16px;
    border-radius: 20px;
    font-weight: bold;
}}

.actions {{
    display: flex;
    gap: 12px;
    margin: 25px 0;
}}

button {{
    border: none;
    border-radius: 7px;
    padding: 13px 22px;
    cursor: pointer;
    font-weight: bold;
    font-size: 14px;
}}

.print-btn {{
    background: #17618b;
    color: white;
}}

footer {{
    text-align: center;
    padding: 25px;
    color: #718096;
    font-size: 13px;
}}

@media(max-width: 750px) {{
    .cards {{
        grid-template-columns: repeat(2, 1fr);
    }}
}}

@media print {{
    body {{
        background: white;
    }}

    .header {{
        background: #153b59 !important;
        print-color-adjust: exact;
    }}

    .actions {{
        display: none;
    }}

    .card, .chart-box, .info-box {{
        box-shadow: none;
        border: 1px solid #ddd;
    }}

    tr {{
        page-break-inside: avoid;
    }}

    @page {{
        size: landscape;
        margin: 12mm;
    }}
}}

</style>
</head>

<body>

<div class="header">
    <h1>WEB SECURITY ASSESSMENT</h1>
    <p>Automated Web Application Security Analysis Dashboard</p>
</div>

<div class="container">

    <div class="actions">
        <button class="print-btn" onclick="window.print()">
            Print / Save as PDF
        </button>
    </div>

    <div class="top-info">

        <div class="info-box">
            <small>ASSESSMENT TARGET</small>
            <p>{html.escape(TARGET_URL)}</p>
        </div>

        <div class="info-box">
            <small>ASSESSMENT DATE</small>
            <p>{date}</p>
        </div>

        <div class="info-box">
            <small>ASSESSMENT TIME</small>
            <p>{timestamp}</p>
        </div>

        <div class="info-box">
            <small>TESTING SCOPE</small>
            <p>Authorized Local Lab</p>
        </div>

    </div>

    <h2>Executive Summary</h2>

    <div class="status">{status}</div>

    <div class="cards">

        <div class="card">
            <h3>{total}</h3>
            <p>Total Findings</p>
        </div>

        <div class="card">
            <h3>{high}</h3>
            <p>High Risk</p>
        </div>

        <div class="card">
            <h3>{medium}</h3>
            <p>Medium Risk</p>
        </div>

        <div class="card">
            <h3>{low}</h3>
            <p>Low Risk</p>
        </div>

    </div>

    <h2>Security Severity Distribution</h2>

    <div class="chart-box">

        <div class="bar-row">
            <div class="bar-label">
                <span>High Risk</span>
                <span>{high}</span>
            </div>
            <div class="bar-bg">
                <div class="bar high-bar"
                     style="width:{high_width}%"></div>
            </div>
        </div>

        <div class="bar-row">
            <div class="bar-label">
                <span>Medium Risk</span>
                <span>{medium}</span>
            </div>
            <div class="bar-bg">
                <div class="bar medium-bar"
                     style="width:{medium_width}%"></div>
            </div>
        </div>

        <div class="bar-row">
            <div class="bar-label">
                <span>Low Risk</span>
                <span>{low}</span>
            </div>
            <div class="bar-bg">
                <div class="bar low-bar"
                     style="width:{low_width}%"></div>
            </div>
        </div>

    </div>

    <h2>Scan History & Comparison</h2>

    <div class="chart-box">

        <p><b>Previous Scan:</b> {previous_label}</p>
        <p><b>Previous Findings:</b> {previous_total}</p>
        <p><b>Current Findings:</b> {total}</p>
        <p>{comparison_status}</p>

        <div class="cards">

            <div class="card">
                <h3>{len(comparison['new'])}</h3>
                <p>New Findings</p>
            </div>

            <div class="card">
                <h3>{len(comparison['resolved'])}</h3>
                <p>Resolved Findings</p>
            </div>

            <div class="card">
                <h3>{len(comparison['changed'])}</h3>
                <p>Severity Changes</p>
            </div>

            <div class="card">
                <h3>{len(history)}</h3>
                <p>Total Scans Recorded</p>
            </div>

        </div>

    </div>

    <h2>Newly Detected Findings</h2>

    <div class="table-container">
        <table>
            <tr>
                <th>Finding</th>
                <th>Severity</th>
            </tr>
            {new_rows}
        </table>
    </div>

    <h2>Resolved Findings</h2>

    <div class="table-container">
        <table>
            <tr>
                <th>Finding</th>
                <th>Previous Severity</th>
            </tr>
            {resolved_rows}
        </table>
    </div>

    <h2>Severity Changes</h2>

    <div class="table-container">
        <table>
            <tr>
                <th>Finding</th>
                <th>Previous → Current</th>
            </tr>
            {changed_rows}
        </table>
    </div>

    <h2>Previous Scan Records</h2>

    <div class="table-container">
        <table>
            <tr>
                <th>Scan No.</th>
                <th>Date & Time</th>
                <th>Total</th>
                <th>High</th>
                <th>Medium</th>
                <th>Low</th>
            </tr>
            {history_rows}
        </table>
    </div>

    <h2>Detailed Security Findings</h2>

    <div class="table-container">
        <table>
            <thead>
                <tr>
                    <th>No.</th>
                    <th>Finding</th>
                    <th>Severity</th>
                    <th>Evidence</th>
                    <th>Recommendation</th>
                </tr>
            </thead>

            <tbody>
                {rows}
            </tbody>
        </table>
    </div>

    <h2>Assessment Conclusion</h2>

    <div class="chart-box">
        <p>
            The automated assessment examined security headers,
            HTTP methods, directory listing indicators and
            cookie security attributes.
        </p>

        <p>
            Total findings identified: <b>{total}</b>.
        </p>

        <p>
            This assessment represents the checks performed
            against the authorized local testing application.
            It does not establish that the application is
            completely vulnerability-free.
        </p>
    </div>

</div>

<footer>
    Web Security Assessment Tool | Developed using Python
    <br>
    Authorized Local Security Testing Environment
</footer>

</body>
</html>
"""

    with open(REPORT_FILE, "w", encoding="utf-8") as file:
        file.write(report)

    print("\n====================================")
    print("       REPORT GENERATED")
    print("====================================")
    print(f"HTML Report: {REPORT_FILE}")
    print(f"History: {HISTORY_FILE}")
    print(f"Total Findings: {total}")
    print(f"New Findings: {len(comparison['new'])}")
    print(f"Resolved Findings: {len(comparison['resolved'])}")
    print(f"Total Scans: {len(history)}")
    print("====================================")


if __name__ == "__main__":

    findings = run_scan()

    if findings is not None:
        generate_report(findings)
