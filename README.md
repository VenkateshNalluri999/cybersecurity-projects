# Cybersecurity Projects

Fifteen small defensive security tools in Python. They use only the standard library (Python 3.10 or newer), so there is nothing to install.

| Project | What it does |
| --- | --- |
| [SSH Brute-Force Detector](01-ssh-bruteforce-detector/) | Finds brute-force, password-spraying and likely compromised accounts in `auth.log`. |
| [File Integrity Monitor](02-file-integrity-monitor/) | Records SHA-256 hashes of a folder and reports files that were added, removed or modified. |
| [Password Auditor](03-password-auditor/) | Rates passwords offline, with an optional Have I Been Pwned lookup. |
| [Secret Scanner](04-secret-scanner/) | Scans source code for committed API keys, tokens and private keys. |
| [Phishing Email Analyzer](05-phishing-email-analyzer/) | Scores a saved `.eml` file for phishing indicators without opening anything in it. |
| [HTTP Security Header Auditor](06-http-header-auditor/) | Grades a site's security headers and cookie flags from A to F. |
| [TLS Certificate Checker](07-tls-certificate-checker/) | Verifies certificates and warns before they expire. |
| [Port Auditor](08-port-auditor/) | Finds open TCP ports on your own hosts that are not on an allowlist. |
| [IOC Extractor](09-ioc-extractor/) | Pulls indicators of compromise out of threat reports. |
| [JWT Inspector](10-jwt-inspector/) | Decodes a JSON Web Token locally and reviews it for security mistakes. |
| [Dockerfile Auditor](11-dockerfile-auditor/) | Static security checks for Dockerfiles. |
| [Detection Rule Engine](12-detection-rule-engine/) | A small Sigma-inspired engine that runs JSON detection rules over event logs. |
| [Dependency Vulnerability Checker](13-dependency-vulnerability-checker/) | Checks pinned Python packages against the OSV.dev vulnerability database. |
| [AWS IAM Policy Analyzer](14-iam-policy-analyzer/) | Finds over-permissive statements in AWS policies, offline. |
| [Web Attack Log Analyzer](15-web-attack-log-analyzer/) | Finds attack attempts in Apache and Nginx access logs. |

## Run the tests

```
python run_tests.py
```

Each project also has its own README with usage, sample output and known limitations.

## Responsible use

These tools are for defence and learning. Only audit systems and data that you own or have permission to test. Sample data is synthetic and uses reserved documentation addresses.
