# 🎯 T4 Bug Bounty Auto Scanner

> Automated T4 (Low / Informational) vulnerability scanner for Web & API targets — built for ethical bug bounty hunters on Kali Linux.

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=flat-square&logo=python)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-purple?style=flat-square&logo=linux)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Mode](https://img.shields.io/badge/Mode-Web%20%7C%20API%20%7C%20Full-red?style=flat-square)
![Authorized](https://img.shields.io/badge/⚠%20Authorized%20Testing%20Only-orange?style=flat-square)

---

## ⚠️ Disclaimer

> **This tool is for authorized penetration testing and bug bounty programs only.**
> Only use this tool against targets you have **explicit written permission** to test.
> The author is not responsible for any misuse or damage caused by this tool.
> Always follow responsible disclosure guidelines (HackerOne, Bugcrowd, etc.).

---

## 📸 Preview

```
 ████████╗██╗  ██╗    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
    ██╔══╝██║  ██║    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
    ██║   ███████║    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
    ...

  Select Testing Mode:

  [1] 🌐  Web Testing
  [2] ⚡  API Testing
  [3] 🔥  Full Scan
  [0] ✕   Exit
```

---

## ✨ Features

- 🌐 **Web Testing Mode** — 10 vulnerability categories, 60+ automated checks
- ⚡ **API Testing Mode** — 10 vulnerability categories covering REST & GraphQL APIs
- 🔥 **Full Scan Mode** — Runs both Web + API checks in one go
- 🎨 **Color-coded terminal output** — FOUND / SAFE / INFO at a glance
- 📄 **Auto report export** — Saves `.txt` report with evidence, paths & fix recommendations
- ⚡ **Fast** — Concurrent checks, configurable timeout
- 🖥️ **CLI arguments** — Automate with `-u URL -m mode` flags

---

## 🔧 Installation

```bash
# Clone the repository
git clone https://github.com/yourusername/t4-bug-bounty-scanner.git
cd t4-bug-bounty-scanner

# Install dependencies
pip3 install requests

# Make executable
chmod +x t4scanner.py
```

---

## 🚀 Usage

### Interactive Mode (recommended)
```bash
python3 t4scanner.py
```
Select mode → Enter target URL → Scanner runs automatically.

### Command-Line Mode
```bash
# Web testing only
python3 t4scanner.py -u https://target.com -m web

# API testing only
python3 t4scanner.py -u https://target.com -m api

# Full scan (Web + API)
python3 t4scanner.py -u https://target.com -m full
```

### Arguments
| Flag | Description | Example |
|------|-------------|---------|
| `-u` / `--url` | Target URL | `https://example.com` |
| `-m` / `--mode` | Scan mode: `web`, `api`, `full` | `web` |
| `-o` / `--output` | Custom output file name | `report.txt` |

---

## 🌐 Web Testing — Vulnerability Checks

| Category | Checks |
|----------|--------|
| 🛡️ **Security Headers** | X-Frame-Options, CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, X-XSS-Protection, Cache-Control |
| 🔎 **Information Disclosure** | Server version, X-Powered-By, X-AspNet-Version, stack traces in error pages, sensitive HTML comments, CMS/generator meta tag |
| 📁 **Sensitive File Exposure** | `.git`, `.env`, `.env.local`, `.env.prod`, `.htaccess`, `.htpasswd`, `web.config`, `phpinfo.php`, `backup.zip`, `db.sql`, `.DS_Store`, `composer.json`, `package.json`, `README.md`, `crossdomain.xml`, `robots.txt` (25+ files) |
| 🔧 **HTTP Methods** | TRACE (XST), PUT, DELETE, PATCH, CONNECT — OPTIONS Allow header analysis |
| 🌐 **CORS Misconfiguration** | Wildcard origin, origin reflection, null origin, suffix bypass, prefix bypass |
| 🍪 **Cookie Security Flags** | HttpOnly, Secure, SameSite on all Set-Cookie headers |
| ↩️ **Open Redirect** | 15 common params (`url`, `redirect`, `next`, `return`, `goto`, `ReturnUrl`, `redirect_uri`, etc.) |
| 📂 **Directory Listing** | 13 common directories: `uploads`, `images`, `files`, `assets`, `static`, `backup`, `media`, `logs`, `temp` |
| ⚙️ **Admin Panel Exposure** | 20+ paths: `/admin`, `/phpmyadmin`, `/wp-admin`, `/cpanel`, `/adminer`, `/manager`, `/console`, `/backend` |
| 🔒 **SSL / TLS Issues** | HTTP→HTTPS redirect, HSTS includeSubDomains, mixed content resources |

---

## ⚡ API Testing — Vulnerability Checks

| Category | Checks |
|----------|--------|
| 📚 **API Docs Exposure** | Swagger UI, OpenAPI JSON/YAML, ReDoc, GraphQL Playground, Postman Collection, OIDC config (25+ paths) |
| ◉ **GraphQL Issues** | Introspection enabled, field suggestions, query batching (rate limit bypass) |
| 🔢 **API Version Enumeration** | v1, v2, v3, v4, beta, dev, alpha, latest — old version detection |
| ⚙️ **HTTP Methods on API** | PUT, DELETE, PATCH on common API endpoints without authorization |
| ⏱️ **Rate Limiting** | 10-request flood test on auth endpoints, checks for 429 response, rate-limit headers |
| 🔑 **JWT Issues** | `alg:none` bypass, token in URL, unauthenticated access to protected endpoints |
| 📡 **API Info Disclosure** | Verbose error messages, internal IP in headers, Spring Boot `/actuator` endpoints, `/env`, `/metrics`, `/debug` |
| 🧩 **Mass Assignment & IDOR** | Extra fields (`role:admin`, `isAdmin:true`) on register endpoints, user ID enumeration |
| 🌍 **API CORS Issues** | Wildcard + credentials, origin reflection, null origin on API endpoints |
| 🍪 **API Cookies** | Same cookie flag checks applied to API auth responses |

---

## 📊 Sample Output

```
────────────────────────────────────────────────────────────────
  🛡 Security Headers
────────────────────────────────────────────────────────────────
  ● Missing X-Frame-Options                               [FOUND]
    ↳ Header not present in response
  ● Missing Content-Security-Policy                       [FOUND]
    ↳ Header not present in response
  ● Missing X-Content-Type-Options                        [FOUND]
    ↳ Header not present in response
  ● Missing Strict-Transport-Security                     [SAFE]
  ● Missing Referrer-Policy                               [FOUND]
    ↳ Header not present in response

────────────────────────────────────────────────────────────────
  📁 Sensitive File Exposure
────────────────────────────────────────────────────────────────
  ● .git Repository Exposed                               [FOUND]
    ↳ HTTP 200 | 23 bytes at /.git/HEAD
  ● .env File Accessible                                  [FOUND]
    ↳ HTTP 200 | 412 bytes at /.env
```

---

## 📄 Report Export

After every scan, a report is automatically saved:

```
t4_report_target_com_20240315_143022.txt
```

Report includes:
- Target, mode, date, total checks
- Each finding with severity, path, evidence, and remediation
- Summary of LOW vs INFORMATIONAL findings

---

## 📦 Requirements

| Requirement | Version |
|-------------|---------|
| Python | 3.8+ |
| requests | Latest |
| Kali Linux | Any (also works on Ubuntu/Debian) |

```bash
pip3 install requests
```

No other external tools required — pure Python.

---

## 🗂️ Project Structure

```
t4-bug-bounty-scanner/
├── t4scanner.py       # Main scanner script
├── README.md          # This file
└── reports/           # Auto-generated scan reports (gitignored)
```

---

## 🤝 Contributing

Contributions are welcome. To add new checks:

1. Fork the repository
2. Add your check function following the existing pattern
3. Register it in `run_web_scan()` or `run_api_scan()`
4. Submit a pull request with a description of the vulnerability added

---

## 📜 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 🙏 Credits

Built for the bug bounty community. Inspired by common T4-level findings on HackerOne and Bugcrowd programs.

> **Remember:** Always test only on authorized targets. Happy hunting! 🎯
