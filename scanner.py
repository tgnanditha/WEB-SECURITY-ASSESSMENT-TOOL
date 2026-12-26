
import requests
import json
import csv
import os

from urllib.parse import urlparse
from datetime import datetime


# Local authorized testing application
TARGET_URL = "http://127.0.0.1:5055"

REQUIRED_HEADERS = [
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy"
]


# Validate target: local testing only
def validate_target(url):
    parsed = urlparse(url)

    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Only local testing is allowed.")

    if parsed.scheme != "http":
        raise ValueError("Use the configured local HTTP lab.")

    return url.rstrip("/")


# Add a security finding
def add_finding(findings, title, severity, evidence, recommendation):
    findings.append({
        "title": title,
        "severity": severity,
        "evidence": evidence,
        "recommendation": recommendation
    })


# 1. Security header assessment
def check_security_headers(response, findings):
    print("\n[1] Checking Security Headers...")

    for header in REQUIRED_HEADERS:

        if header not in response.headers:
            add_finding(
                findings,
                f"Missing Security Header: {header}",
                "Medium",
                f"HTTP response does not contain {header}.",
                f"Configure the application to send {header}."
            )

            print(f"[!] Missing: {header}")

        else:
            print(f"[+] Present: {header}")


# 2. HTTP methods assessment
def check_http_methods(url, findings):
    print("\n[2] Checking HTTP Methods...")

    try:
        response = requests.options(url, timeout=5)

        allowed = response.headers.get("Allow", "")

        methods = [
            method.strip().upper()
            for method in allowed.split(",")
        ]

        print(f"[+] Allowed methods: {allowed or 'Not disclosed'}")

        if "TRACE" in methods:
            add_finding(
                findings,
                "TRACE HTTP Method Enabled",
                "Medium",
                f"TRACE appears in Allow header: {allowed}",
                "Disable TRACE unless explicitly required."
            )

            print("[!] TRACE method advertised.")

        else:
            print("[+] TRACE method not advertised.")

    except requests.RequestException as error:
        print(f"[!] HTTP method check failed: {error}")


# 3. Directory listing assessment
def check_public_resources(url, findings):
    print("\n[3] Checking Directory Listing...")

    try:
        response = requests.get(
            url + "/public/",
            timeout=5
        )

        if response.status_code == 200:
            page = response.text.lower()

            markers = [
                "index of /",
                "parent directory"
            ]

            if any(marker in page for marker in markers):
                add_finding(
                    findings,
                    "Possible Directory Listing Enabled",
                    "Medium",
                    "Directory-index indicators found in response.",
                    "Disable automatic directory indexing."
                )

                print("[!] Possible directory listing detected.")

            else:
                print(
                    "[+] No recognizable automatic directory listing found."
                )

        else:
            print(
                f"[+] Resource page returned HTTP {response.status_code}."
            )

    except requests.RequestException as error:
        print(f"[!] Directory listing check failed: {error}")


# 4. Cookie security assessment
def check_cookie_security(url, findings):
    print("\n[4] Checking Cookie Security...")

    try:
        response = requests.get(
            url + "/cookie-test",
            timeout=5
        )

        cookies = response.headers.get("Set-Cookie", "")

        if not cookies:
            print("[+] No cookies were set.")
            return

        cookie_lower = cookies.lower()

        # Check HttpOnly
        if "httponly" not in cookie_lower:
            add_finding(
                findings,
                "Cookie Missing HttpOnly",
                "Medium",
                "Test cookie does not include HttpOnly.",
                "Enable the HttpOnly attribute."
            )

            print("[!] Missing HttpOnly")

        else:
            print("[+] HttpOnly present.")

        # Check Secure
        if "secure" not in cookie_lower:
            add_finding(
                findings,
                "Cookie Missing Secure",
                "Medium",
                "Test cookie does not include Secure.",
                "Use HTTPS and enable the Secure attribute."
            )

            print("[!] Missing Secure")

        else:
            print("[+] Secure present.")

        # Check SameSite
        if "samesite" not in cookie_lower:
            add_finding(
                findings,
                "Cookie Missing SameSite",
                "Low",
                "Test cookie does not include SameSite.",
                "Configure an appropriate SameSite policy."
            )

            print("[!] Missing SameSite")

        else:
            print("[+] SameSite present.")

    except requests.RequestException as error:
        print(f"[!] Cookie check failed: {error}")


# 5. Export scan results to JSON
def export_json(findings, scan_time):

    os.makedirs("reports", exist_ok=True)

    data = {
        "project": "Web Security Assessment Tool",
        "target": TARGET_URL,
        "assessment_type": "Authorized Local Lab",
        "scan_date": scan_time,
        "total_findings": len(findings),
        "findings": findings
    }

    filename = "reports/scan_results.json"

    with open(filename, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=4)

    print(f"[+] JSON report saved: {filename}")


# 6. Export scan results to CSV
def export_csv(findings):

    os.makedirs("reports", exist_ok=True)

    filename = "reports/scan_results.csv"

    fields = [
        "title",
        "severity",
        "evidence",
        "recommendation"
    ]

    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=fields
        )

        writer.writeheader()
        writer.writerows(findings)

    print(f"[+] CSV report saved: {filename}")


# Main scanner
def run_scan():

    findings = []

    target = validate_target(TARGET_URL)

    scan_time = datetime.now().strftime(
        "%d-%m-%Y %H:%M:%S"
    )

    print("=" * 55)
    print("       WEB SECURITY ASSESSMENT TOOL")
    print("=" * 55)

    print(f"Target: {target}")
    print("Scope: Local authorized testing application")

    try:
        response = requests.get(target, timeout=5)

        print(
            f"\n[+] Application Status: HTTP {response.status_code}"
        )

        if response.status_code != 200:
            print("[!] Application did not return HTTP 200.")

        check_security_headers(response, findings)

        check_http_methods(target, findings)

        check_public_resources(target, findings)

        check_cookie_security(target, findings)

    except requests.RequestException as error:
        print(f"\n[ERROR] Could not connect: {error}")
        return None

    print("\n" + "=" * 55)
    print("              SCAN SUMMARY")
    print("=" * 55)

    print(f"Total findings: {len(findings)}")

    for number, finding in enumerate(findings, start=1):

        print(f"\nFinding {number}: {finding['title']}")
        print(f"Severity: {finding['severity']}")
        print(f"Evidence: {finding['evidence']}")
        print(f"Recommendation: {finding['recommendation']}")

    print("\n" + "=" * 55)
    print("             SCAN COMPLETED")
    print("=" * 55)

    export_json(findings, scan_time)
    export_csv(findings)

    return findings


if __name__ == "__main__":
    run_scan()
