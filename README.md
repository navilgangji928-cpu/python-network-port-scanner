# 🌐 Multi-Threaded Network Port Scanner

A fast, lightweight, multi-threaded TCP Port Scanner written in Python. This tool performs network reconnaissance by identifying active ports, resolving hostnames to IP addresses, mapping discovered ports to well-known network services, and attempting banner grabbing.

---

## 🎯 Features

- **High-Speed Multi-Threading:** Utilizes `ThreadPoolExecutor` to scan hundreds of ports concurrently within seconds.
- **Service Name Resolution:** Maps open port numbers against a dictionary of standard IANA service ports (HTTP, HTTPS, SSH, FTP, SMB, RDP, MySQL, etc.).
- **Banner Grabbing:** Automatically attempts to read server service banners on open ports for version detection.
- **Host Resolution:** Supports both raw IP addresses (`192.168.1.1`) and domain names (`scanme.nmap.org`).
- **Automated Report Generation:** Exports scan results with timestamps and service lists directly into structured text files.
- **Zero External Dependencies:** Built entirely with Python standard libraries (`socket`, `concurrent.futures`, `datetime`).

---

## 🛠️ Tech Stack & Concepts Demonstrated

| Component | Technology / Concept |
| :--- | :--- |
| **Language** | Python 3 |
| **Networking** | Sockets (`socket.AF_INET`, `socket.SOCK_STREAM`), TCP 3-Way Handshake |
| **Concurrency** | `concurrent.futures.ThreadPoolExecutor` |
| **Cybersecurity Concepts** | Network Reconnaissance, Port Scanning, Service Identification, Banner Grabbing |

---

## 🚀 Installation & Usage

### Prerequisites
Make sure Python 3.8+ is installed on your system.

### Running the Scanner
```bash
python port_scanner.py
```

### Example Interactive Session
```text
--- Network Port Scanner Setup ---
Enter Target IP or Domain (e.g. 127.0.0.1 or scanme.nmap.org): scanme.nmap.org
Enter start port [Default: 1]: 1
Enter end port [Default: 1024]: 100

=================================================================
   🌐 PYTHON MULTI-THREADED NETWORK PORT SCANNER 🌐   
=================================================================
 Target Host   : scanme.nmap.org
 Resolved IP   : 45.33.32.156
 Port Range    : 1 - 100
 Worker Threads: 100
 Scan Started  : 2026-08-28 15:20:00
=================================================================
PORT       STATUS     SERVICE NAME
-----------------------------------------------------------------
[+] 22     OPEN       SSH (Secure Shell) | Banner: SSH-2.0-OpenSSH_6.6.1p1
[+] 80     OPEN       HTTP (Web Traffic)
=================================================================
 Scan Finished in 1.45 seconds.
 Total Open Ports Found: 2
=================================================================
```

---

## ⚠️ Disclaimer
This tool is developed for **educational and defensive cybersecurity assessment purposes only**. Only scan networks and hosts you own or have explicit written permission to test (such as `127.0.0.1` or `scanme.nmap.org`).
