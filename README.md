# Blind SQL Injection & Authentication Hardening Lab

A local, end-to-end AppSec and SOC detection lab built with **Node.js (Express)**, **MySQL**, **Burp Suite**, and **Python**. This project demonstrates how boolean-based and time-based blind SQL injection and weak authentication flows behave in a vulnerable web app, how to remediate them securely, and how to detect probing and brute-force attempts via log analysis mapped to **OWASP Top 10** and **MITRE ATT&CK**.

> **Disclaimer:** Built strictly for local educational and defensive testing (`127.0.0.1`). Do not deploy `vulnerable-app/` to any public network or test against systems without explicit authorization.

---

## Architecture & Repository Structure

```text
blind-sqli-auth-hardening-lab/
├── vulnerable-app/            # Intentionally vulnerable Express + MySQL app (Port 3000)
│   ├── views/login.html       # Local UI for login & user-lookup testing
│   ├── db.js                  # MySQL connection pool
│   ├── server.js              # String-concatenated queries & distinct auth errors
│   ├── schema.sql             # Database schema & seeded test users
│   └── package.json
├── patched-app/               # Hardened Express + MySQL app (Port 3001)
│   ├── views/login.html       # Hardened UI
│   ├── db.js                  # MySQL connection pool
│   ├── server.js              # Parameterized queries, bcrypt, uniform errors, lockout
│   └── package.json
├── detection-rules/           # Blue-team log analysis & framework mapping
│   ├── log_analyzer.py        # Python JSON-lines access log analyzer
│   └── mitre_owasp_mapping.md # Mapping of attacks, fixes, and detections
├── notes/                     # Lab testing notes & observations
│   ├── auth_testing_observations.md
│   └── boolean_vs_time_sqli.md
└── README.md