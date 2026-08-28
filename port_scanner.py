#!/usr/bin/env python3
"""
Python Multi-Threaded Network Port Scanner
Author: Cybersecurity Portfolio Project
Description: Fast, multi-threaded TCP port scanner with service identification
             and banner grabbing capabilities.
"""

import socket
import sys
import time
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

# Common Ports and their standard service names
COMMON_PORTS = {
    20: "FTP-Data",
    21: "FTP (File Transfer Protocol)",
    22: "SSH (Secure Shell)",
    23: "Telnet (Unencrypted Remote Access)",
    25: "SMTP (Simple Mail Transfer)",
    53: "DNS (Domain Name System)",
    80: "HTTP (Web Traffic)",
    110: "POP3 (Post Office Protocol)",
    123: "NTP (Network Time Protocol)",
    143: "IMAP (Internet Message Access)",
    443: "HTTPS (Encrypted Web Traffic)",
    445: "SMB (Server Message Block)",
    993: "IMAPS (Secure IMAP)",
    995: "POP3S (Secure POP3)",
    1433: "MSSQL (Microsoft SQL Server)",
    1521: "Oracle Database",
    3306: "MySQL Database",
    3389: "RDP (Remote Desktop Protocol)",
    5432: "PostgreSQL Database",
    6379: "Redis Key-Value Store",
    8080: "HTTP-Proxy / Alternate Web Server",
    8443: "HTTPS-Alt (Secure Web Server)"
}

def print_banner(target_host, target_ip, start_port, end_port, max_threads):
    """Displays a clean ASCII start banner."""
    print("=" * 65)
    print("   🌐 PYTHON MULTI-THREADED NETWORK PORT SCANNER 🌐   ")
    print("=" * 65)
    print(f" Target Host   : {target_host}")
    print(f" Resolved IP   : {target_ip}")
    print(f" Port Range    : {start_port} - {end_port}")
    print(f" Worker Threads: {max_threads}")
    print(f" Scan Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 65)
    print(f"{'PORT':<10} {'STATUS':<10} {'SERVICE NAME'}")
    print("-" * 65)

def grab_banner(sock):
    """Attempts to read the initial welcome message (banner) from an open port."""
    try:
        sock.settimeout(1.0)
        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        return banner if banner else None
    except Exception:
        return None

def scan_port(target_ip, port, timeout=1.0):
    """
    Attempts to establish a TCP 3-way handshake on a specific port.
    Returns port details if open, or None if closed/filtered.
    """
    # AF_INET = IPv4, SOCK_STREAM = TCP connection
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        try:
            # Connect attempt (0 = Success, Error code = Closed/Filtered)
            result = s.connect_ex((target_ip, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "Unknown Service")
                banner = grab_banner(s)
                return {
                    "port": port,
                    "status": "OPEN",
                    "service": service,
                    "banner": banner
                }
        except socket.error:
            pass
    return None

def main():
    # Prompt the user for target information
    print("\n--- Network Port Scanner Setup ---")
    target_input = input("Enter Target IP or Domain (e.g. 127.0.0.1 or scanme.nmap.org): ").strip()
    
    if not target_input:
        target_input = "127.0.0.1" # Default to localhost
        print(f"No target entered. Defaulting to: {target_input}")

    # Resolve domain name to IP address
    try:
        target_ip = socket.gethostbyname(target_input)
    except socket.gaierror:
        print(f"\n[!] Error: Could not resolve hostname '{target_input}'. Check your connection or domain.")
        sys.exit(1)

    # Ask for port range
    try:
        start_port_str = input("Enter start port [Default: 1]: ").strip()
        start_port = int(start_port_str) if start_port_str else 1

        end_port_str = input("Enter end port [Default: 1024]: ").strip()
        end_port = int(end_port_str) if end_port_str else 1024

        if start_port < 1 or end_port > 65535 or start_port > end_port:
            print("[!] Invalid port range. Port numbers must be between 1 and 65535.")
            sys.exit(1)
    except ValueError:
        print("[!] Error: Port numbers must be valid integers.")
        sys.exit(1)

    max_threads = 100 # Concurrently scan up to 100 ports at once
    open_ports = []

    print_banner(target_input, target_ip, start_port, end_port, max_threads)
    start_time = time.time()

    # Use ThreadPoolExecutor for fast parallel scanning
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        # Create a scan task for each port in the requested range
        futures = [executor.submit(scan_port, target_ip, port) for port in range(start_port, end_port + 1)]
        
        for future in futures:
            res = future.result()
            if res:
                open_ports.append(res)
                banner_info = f" | Banner: {res['banner']}" if res['banner'] else ""
                print(f"[+] {res['port']:<6} {'OPEN':<10} {res['service']}{banner_info}")

    end_time = time.time()
    duration = round(end_time - start_time, 2)

    print("=" * 65)
    print(f" Scan Finished in {duration} seconds.")
    print(f" Total Open Ports Found: {len(open_ports)}")
    print("=" * 65)

    if open_ports:
        save = input("\nDo you want to save results to a report file? (y/n): ").strip().lower()
        if save == 'y':
            filename = f"scan_report_{target_ip.replace('.', '_')}.txt"
            with open(filename, "w") as f:
                f.write(f"PORT SCAN REPORT FOR: {target_input} ({target_ip})\n")
                f.write(f"Scanned at: {datetime.now()}\n")
                f.write(f"Scan Duration: {duration}s\n\n")
                f.write(f"{'PORT':<10} {'STATUS':<10} {'SERVICE'}\n")
                f.write("-" * 50 + "\n")
                for p in open_ports:
                    f.write(f"{p['port']:<10} {p['status']:<10} {p['service']}\n")
            print(f"[✓] Report successfully saved to: {filename}")

if __name__ == "__main__":
    main()
