# 🛡️ NetRecon - Intelligent Network Reconnaissance Scanner

**NetRecon** is an advanced network reconnaissance tool written in Python, designed to be fast, intelligent, and user-friendly for both professionals and beginners. The tool scans the top 50 most common TCP ports, performs banner grabbing for service identification, estimates the target operating system through TTL analysis, and exports results into professional JSON and HTML reports.

[![Python Version](https://img.shields.io/badge/python-3.10%2B-blue)](https://python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Platform: Linux](https://img.shields.io/badge/platform-Linux-green)](https://linux.org)

---

## 📋 Key Features

* ⚡ **High Performance**: Utilizes multithreading with semaphore-based concurrency control to scan 50 ports in under 15 seconds.
* 🕵️ **Banner Grabbing**: Captures service banners (e.g., OpenSSH, Apache) to identify running services and versions.
* 🖥️ **Operating System Detection**: Estimates whether the target is running Linux or Windows based on TTL value analysis.
* 📊 **Professional Reporting**: Exports scan results in both JSON (for automation and scripting) and HTML (for browser-friendly viewing) formats.
* 🎯 **Focused and Effective**: Targets the top 50 most commonly used ports in penetration testing and reconnaissance activities.
* 🛡️ **Network-Friendly**: Includes rate-limiting mechanisms to reduce the risk of IP blocking or network disruption.

---

## 📦 Requirements

* **Operating System:** Linux (recommended), macOS, or Windows with WSL support.
* **Programming Language:** Python 3.10 or later.
* **Dependencies:** Uses only Python standard libraries (`socket`, `threading`, `json`, `time`, `sys`). **No external packages are required.**

---

## ⚙️ Installation

**Clone the repository:**

```bash
git clone https://github.com/Muammal-Cy/netrecon.git
cd netrecon
```
