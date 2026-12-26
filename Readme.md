# Web Security Assessment Tool

A Python-based Web Security Assessment Tool designed to identify selected web security configuration issues in an authorized local testing environment.

The project uses Python and Flask to create a local testing application and an automated scanner to assess HTTP security headers, HTTP methods, directory listing indicators, and cookie security attributes. It also generates JSON, CSV, and HTML reports with scan history and comparison features.

---

## Project Overview

Web application security is an important aspect of cybersecurity. Incorrect security configurations can expose applications to potential risks.

This project demonstrates how basic web security checks can be automated using Python. The tool communicates with a locally hosted Flask application, examines selected security configurations, identifies missing security attributes, and generates reports containing the assessment results.

The project is developed for educational purposes and authorized local security testing.

## Objectives

- Automate basic web security configuration checks.
- Identify missing HTTP security headers.
- Review advertised HTTP methods.
- Detect basic directory listing indicators.
- Assess cookie security attributes.
- Generate structured security assessment reports.
- Maintain scan history and compare previous results.
- Understand basic vulnerability identification and remediation.

## Features

### 1. Security Header Assessment

Checks the presence of the following HTTP security headers:

- X-Content-Type-Options
- X-Frame-Options
- Content-Security-Policy

Missing headers are recorded as security findings.

### 2. HTTP Methods Assessment

Examines the HTTP Allow response header to check whether the TRACE method is advertised.

### 3. Directory Listing Assessment

Checks the designated public resources endpoint for basic directory-index indicators, such as:

- Index of /
- Parent Directory

### 4. Cookie Security Assessment

Examines the test cookie for the following attributes:

- HttpOnly
- Secure
- SameSite

Missing attributes are recorded with appropriate severity levels.

### 5. Multiple Report Formats

The tool generates three types of reports:

- **JSON:** Structured scan results.
- **CSV:** Tabular security findings.
- **HTML:** Interactive-style dashboard for viewing assessment results and scan history.

### 6. Scan History and Comparison

The reporting module maintains previous scan records and compares findings between scans.

It displays:

- New findings
- Resolved findings
- Severity changes
- Total scans recorded
- Previous scan results

---

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Main programming language |
| Flask | Local testing web application |
| Requests | HTTP communication |
| JSON | Structured report storage |
| CSV | Tabular report export |
| HTML | Security assessment dashboard |
| Visual Studio Code | Development environment |

## Project Architecture

The project consists of three main Python files.

**1. lab_app.py**

Creates the local Flask application and provides testing endpoints.

**2. scanner.py**

Performs the security checks, identifies findings, and exports scan results.

**3. report.py**

Generates the HTML dashboard, stores scan history, and compares previous and current findings.

## Project Structure

```text
Web-Security-Assessment-Tool/
│
├── lab_app.py
├── scanner.py
├── report.py
├── requirements.txt
├── README.md
│
└── reports/
    ├── scan_results.json
    ├── scan_results.csv
    ├── scan_history.json
    └── security_assessment_report.html
```

The reports directory is generated when the application runs.

## Installation and Setup

### Prerequisites

- Python 3.10 or later
- Visual Studio Code
- Basic knowledge of Python
- Windows, Linux, or macOS

### Step 1: Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/Web-Security-Assessment-Tool.git
```

Navigate to the project directory:

```bash
cd Web-Security-Assessment-Tool
```

### Step 2: Create a Virtual Environment

For Windows:

```powershell
python -m venv .venv
```

Activate it:

```powershell
.venv\Scripts\activate
```

### Step 3: Install Dependencies

```bash
pip install -r requirements.txt
```

If requirements.txt is not available, install the dependencies using:

```bash
pip install flask requests
```

## Running the Project

The project requires two terminal windows.

### Terminal 1: Start the Flask Application

```bash
python lab_app.py
```

The local application will be available at:

```text
http://127.0.0.1:5055
```

Keep the Flask server running.

### Terminal 2: Run the Security Scanner

```bash
python scanner.py
```

The scanner performs the configured checks and generates JSON and CSV reports.

### Generate the HTML Dashboard

```bash
python report.py
```

The generated dashboard will be saved at:

```text
reports/security_assessment_report.html
```

Open this file in a web browser to view the assessment results.

**Important:** The report script performs its own scan. Run it separately when you want to update the dashboard and scan history.

---

## Testing and Results

The tool was tested using a locally hosted Flask application.

A controlled test was performed by temporarily removing the HttpOnly attribute from the test cookie.

### Test Case 1: Vulnerability Detection

The scanner identified the missing HttpOnly attribute.

Observed result:

```text
[!] Missing HttpOnly
[+] Secure present.
[+] SameSite present.

Total findings: 1

Finding: Cookie Missing HttpOnly
Severity: Medium
```

### Test Case 2: Vulnerability Resolution

After restoring the HttpOnly attribute, the scanner was executed again.

Observed result:

```text
[+] HttpOnly present.
[+] Secure present.
[+] SameSite present.

Total findings: 0

New Findings: 0
Resolved Findings: 1
Total Scans: 5
```

This demonstrated that the scan-history comparison feature could identify a finding and subsequently record its resolution.

## Sample Assessment Results

| Security Check | Final Result |
|---|---|
| Security Headers | Present |
| TRACE Method | Not advertised |
| Directory Listing | No recognizable indicators |
| HttpOnly | Present |
| Secure | Present |
| SameSite | Present |
| Current Findings | 0 |
| Resolved Findings | 1 |

These results represent the final local lab assessment, not a guarantee that the application is completely vulnerability-free.

## Advantages

- Beginner-friendly Python implementation.
- Automated security configuration checks.
- Local testing environment.
- Multiple report formats.
- Scan history tracking.
- Identification of newly detected and resolved findings.
- Easy-to-understand HTML dashboard.

## Limitations

- Performs only predefined security checks.
- Does not provide comprehensive penetration testing.
- Directory listing detection relies on basic text indicators.
- HTTP method assessment relies on the advertised Allow header.
- Cookie assessment examines the designated test endpoint only.
- Does not guarantee complete application security.

## Future Enhancements

Possible future improvements include:

- Additional HTTP security header checks.
- Improved security assessment accuracy.
- More detailed vulnerability classification.
- Enhanced dashboard visualizations.
- PDF report generation.
- Configurable assessment options.
- Automated security testing for additional authorized lab endpoints.

## Ethical Considerations

This project is developed strictly for educational purposes and authorized local security testing.

The scanner is configured to restrict its target to localhost addresses:

```text
127.0.0.1
localhost
```

It is not intended for unauthorized scanning of public websites, servers, or third-party applications.

Always obtain permission before performing security assessments on systems that you do not own or administer.

## Conclusion

The Web Security Assessment Tool demonstrates how Python can be used to automate selected web security configuration checks.

By combining Flask, Python Requests, structured report generation, and scan-history comparison, the project provides practical experience in basic web security assessment and vulnerability remediation.

The project also demonstrates the importance of identifying security configuration issues, applying corrective measures, and verifying the results through subsequent assessments.

---

## Author

**T G Nanditha**

Cyber Security Project

Dayananda Sagar Academy of Technology and Management

---

**Project:** Web Security Assessment Tool

**Language:** Python

**Environment:** Authorized Local Testing Lab
## Project Screenshots

### 1. Local Testing Application
![Local Testing Application](screenshots/01-local-application.png)

### 2. Scanner Execution
![Scanner Execution](screenshots/02-scanner-execution.png)

### 3. Security Finding Detection
![Security Finding Detection](screenshots/03-finding-detection.png)

### 4. Scan History Dashboard
![Scan History Dashboard](screenshots/04-scan-history-dashboard.png)

### 5. Final Assessment
![Final Assessment](screenshots/05-assessment-conclusion.png)

