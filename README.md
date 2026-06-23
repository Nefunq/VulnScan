# VulnScan – Ethical Vulnerability Scanner

**VulnScan** is a lightweight, menu‑driven tool for vulnerability discovery. It combines port scanning, public‑data enrichment (Shodan), CVE lookup (Vulners), and basic SQL injection testing – all in one place.

> **Important:** Use this tool **only** on systems you own or have explicit permission to test. Unauthorised scanning is illegal in many jurisdictions.

---

# Features

- **Nmap Port Scan** – Scan a target IP for open ports (1‑1024 by default) and identify services.
- **Shodan Lookup** – Enrich IP information with Shodan (OS, open ports, associated CVEs).
- **SQL Injection Test** – Inject common payloads into a URL parameter and detect SQL errors.
- **CVE Scanner** – Query the Vulners database for known vulnerabilities in a specific service and version.
