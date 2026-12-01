# ShieldCheck — Cybersecurity Vulnerability Scanner

> **Ethical Use Disclaimer:** This tool is built strictly for educational purposes and non-destructive security assessment. Only scan `localhost`, `127.0.0.1`, or systems where you have explicit permission from the owner. Never use this tool for unauthorized testing or exploitation.

---

## 1. Project Introduction

**ShieldCheck** is a beginner-friendly web-based Cybersecurity Vulnerability Scanner built as a college mini project. It helps users check a local or authorized web application for common security weaknesses—such as unnecessary open ports, missing browser security headers, expired or missing SSL/TLS certificates, and exposed software version banners.

Instead of only printing text in a terminal, ShieldCheck provides a modern dark-themed web dashboard where students and developers can view clear security scores, understand each risk in plain English, read practical fixes, and export the results as a downloadable PDF report.

---

## 2. Objectives

* Build a clean, modular Python and Flask web application from scratch.
* Perform **non-destructive, read-only security checks** without sending attack payloads.
* Help beginners understand common web and network security weaknesses and how to fix them.
* Enforce an **authorization confirmation guardrail** before scanning non-localhost targets.
* Present scan results in a modern dashboard with an overall **Security Score (0–100)** and **Risk Level**.
* Generate a professional, downloadable **PDF Vulnerability Report** for documentation and review.

---

## 3. Technologies Used

| Layer | Technology | Purpose |
| :--- | :--- | :--- |
| **Backend** | Python 3, Flask | Runs the local web server and REST API endpoints |
| **HTTP Client** | `requests` | Safely fetches HTTP response headers |
| **Network & TLS** | `socket`, `ssl`, `certifi` | Performs TCP port checks and SSL/TLS certificate inspection |
| **PDF Generation** | `fpdf2` | Creates downloadable PDF assessment reports in memory |
| **Frontend** | HTML5, CSS3, Vanilla JavaScript | Builds the responsive cybersecurity dashboard and interactive filters |

---

## 4. Project Folder Structure

```text
vuln-scanner/
├── app.py                      # Main Flask backend server and API routes
├── requirements.txt            # Python packages required by the project
├── .gitignore                  # Ignores venv/ and temporary Python files
├── README.md                   # Project documentation
├── scanners/
│   ├── __init__.py             # Marks scanners/ as a Python package
│   ├── utils.py                # Target URL/host parsing, permission guard, safe HTTP fetch
│   ├── port_scanner.py         # TCP connect scanner for common service ports
│   ├── header_checker.py       # HTTP security header analyzer
│   ├── ssl_checker.py          # SSL/TLS certificate and protocol inspector
│   ├── version_checker.py      # Passive software version header checker
│   └── report_generator.py     # Unified report builder and fpdf2 PDF generator
├── templates/
│   └── index.html              # Cybersecurity dashboard HTML page
└── static/
    ├── css/
    │   └── style.css           # Dark-mode dashboard styling
    └── js/
        └── app.js              # Frontend logic for scanning, filtering, and PDF download
```

---

## 5. Features of All Four Scanners

### 1) Port Scanner (`scanners/port_scanner.py`)
* Scans **21 common TCP ports** (including FTP `21`, SSH `22`, Telnet `23`, HTTP `80`, HTTPS `443`, SMB `445`, MySQL `3306`, RDP `3389`, Flask `5000`, PostgreSQL `5432`, and Redis `6379`).
* Uses polite TCP `connect_ex` checks with a short timeout (`0.6s`) and multi-threading (`ThreadPoolExecutor`) so scans complete quickly without flooding the host.
* Displays each open port's service name, severity level (`Info`, `Low`, `Medium`, `High`), and remediation advice.

### 2) HTTP Security Header Checker (`scanners/header_checker.py`)
* Inspects 6 essential browser protection headers:
  * `Strict-Transport-Security` (forces HTTPS connections)
  * `Content-Security-Policy` (helps prevent XSS attacks)
  * `X-Frame-Options` (prevents clickjacking)
  * `X-Content-Type-Options` (stops MIME-type sniffing)
  * `Referrer-Policy` (protects URL privacy on outbound links)
  * `Permissions-Policy` (controls browser features like camera and microphone)
* Calculates a **0–100 Header Score** and provides exact configuration tips for any missing header.

### 3) SSL Certificate Checker (`scanners/ssl_checker.py`)
* Connects over TLS (port `443` or custom HTTPS port) using `ssl` and `certifi` trusted root certificates.
* Extracts certificate **Subject (CN)**, **Issuer**, **Valid From / Valid Until** dates, **Days Remaining**, **TLS Protocol Version**, and **Cipher**.
* Flags expired certificates, certificates expiring within 30 days, untrusted/self-signed certificates, or outdated protocols (`TLSv1.0` / `TLSv1.1`).
* Gracefully reports when a local development server runs HTTP only without HTTPS.

### 4) Software Version Checker (`scanners/version_checker.py`)
* Passively reads standard response headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, and `X-Generator`).
* Detects exposed software names and version numbers (for example, `Werkzeug/3.1.9 Python/3.15.2`).
* Warns about version disclosure, checks detected versions against recommended baselines (`Apache`, `nginx`, `PHP`, `OpenSSL`, `Python`, `IIS`), and alerts if Flask's `Werkzeug` development server is exposed.

---

## 6. Installation Instructions

### Prerequisites
* **Python 3** installed on Windows (with the `py` launcher enabled).

### Step-by-Step Setup

1. Open PowerShell and navigate into the project folder:
   ```powershell
   cd C:\Users\vallimuthu\.gemini\antigravity\scratch\vuln-scanner
   ```

2. Create a Python virtual environment (`venv`):
   ```powershell
   py -m venv venv
   ```

3. Install the required libraries from `requirements.txt`:
   ```powershell
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   ```

*(If `python` works directly on your system without a Windows Store alias issue, you may also activate `.\venv\Scripts\Activate.ps1` and run `pip install -r requirements.txt`.)*

---

## 7. How to Run the Project

1. Inside the `vuln-scanner` folder, start the Flask server:
   ```powershell
   .\venv\Scripts\python.exe app.py
   ```
2. You should see Flask running on `http://127.0.0.1:5000`.
3. Open your web browser and visit:
   ```text
   http://127.0.0.1:5000
   ```
4. To stop the server when you are done, press `Ctrl + C` in PowerShell.

---

## 8. How to Use the Dashboard

1. **Enter a Target:** Type a local target such as `http://127.0.0.1:5000` or `localhost` (or click one of the **Quick test** buttons).
2. **Confirm Authorization:** Check the box *"I confirm this target is localhost or a system I have explicit permission to scan."*
3. **Run the Scan:** Click **Run Security Scan**. The dashboard sends a single request to `/api/scan` and displays:
   * **4 KPI Summary Cards:** Overall Security Score (0–100) + Risk Level, Open Ports Found, HTTP Security Headers Score, and SSL/TLS Status.
   * **Vulnerability Report & Recommendations:** Prioritized from `High` to `Info`, with severity filter buttons (`All`, `High`, `Medium`, `Low`, `Info`) and plain-English fix steps.
   * **Detailed Module Cards:** Full tables and key-value details for Ports, HTTP Headers, SSL/TLS Certificate, and Software Versions.

---

## 9. PDF Report Generation

Once a scan finishes, click the **Download PDF Report** button at the top of the dashboard:

* The frontend sends the completed report data to `POST /api/report/pdf`.
* `scanners/report_generator.py` uses `fpdf2` to generate a styled PDF document in memory (no temporary files left on disk).
* The PDF includes:
  * A branded header and timestamp
  * Target summary, Overall Security Score, Risk Level, and severity counts
  * Numbered, color-coded findings with details and security recommendations
  * An educational/authorized-testing disclaimer

---

## 10. Limitations and Future Enhancements

### Current Limitations
* Scans a fixed list of **21 common TCP ports** rather than all 65,535 ports.
* Software version checks rely passively on HTTP response headers; if a server hides its headers, versions are not detected.
* Does not test for deep application vulnerabilities (such as SQL injection, authentication bypass, or directory brute-forcing) to remain strictly non-destructive.
* Scan results are held in memory for the current session rather than saved to a database.

### Future Enhancements
* Add **SQLite scan history** so users can compare past and present scans over time.
* Support **custom port ranges** (with safe rate limits) on the dashboard.
* Add **DNS and WHOIS / SPF / DMARC** email security record checks.
* Export reports in additional formats such as **JSON** or **CSV** alongside PDF.

---

## 11. Conclusion

**ShieldCheck** demonstrates how Python, Flask, and web technologies can work together to build a practical, safe, and educational cybersecurity tool. By combining port scanning, HTTP security header analysis, SSL/TLS inspection, passive version checking, and automated PDF reporting into a single dashboard, this project highlights both how security weaknesses are detected and how developers can fix them responsibly.
