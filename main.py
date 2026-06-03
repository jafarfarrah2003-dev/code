#!/usr/bin/env python3
"""
Main menu for the Cybersecurity USB Toolkit project.
This script will later call the different modules:
- Auto Assessment
- Penetration Testing
- Forensics
- Incident Response
- AI Analysis
- Reporting
"""

import os
import subprocess
from datetime import datetime

# ====== Global paths ======
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(BASE_DIR, "logs")

# Create logs directory if it doesn't exist
os.makedirs(LOG_DIR, exist_ok=True)


def clear_screen():
    """Clear the terminal screen (for better UX)."""
    os.system("clear")


def pause():
    """Pause until user presses Enter."""
    input("\n[+] Press Enter to continue...")


def write_log(filename: str, content: str):
    """
    Helper function to write text to a log file inside logs/ directory.
    It will append, not overwrite.
    """
    filepath = os.path.join(LOG_DIR, filename)
    with open(filepath, "a") as f:
        f.write("\n" + "=" * 60 + "\n")
        f.write(f"Timestamp: {datetime.now()}\n")
        f.write(content + "\n")


# ================== MODULES =================

def auto_assessment():
    """
    Advanced Auto Assessment:
    - System info
    - Network info
    - Local port scan (real)
    - Network device discovery (real)
    - Security scoring (real)
    """
    clear_screen()
    print("[*] Running Advanced Auto-Assessment...\n")

    report = []

    # ===== 1) SYSTEM INFO =====
    report.append("=== SYSTEM INFORMATION ===")
    report.append(subprocess.getoutput("hostnamectl"))
    report.append("")
    report.append("Kernel: " + subprocess.getoutput("uname -r"))
    report.append("Uptime: " + subprocess.getoutput("uptime -p"))

    # ===== 2) NETWORK INFO =====
    report.append("\n=== NETWORK INFORMATION ===")
    ip_info = subprocess.getoutput("ip -4 addr")
    route_info = subprocess.getoutput("ip -4 route")
    dns_info = subprocess.getoutput("cat /etc/resolv.conf")

    report.append("IP Info:\n" + ip_info)
    report.append("\nDefault Route:\n" + route_info)
    report.append("\nDNS:\n" + dns_info)

    # Extract interface IP
    my_ip_raw = subprocess.getoutput("hostname -I").strip()
    if my_ip_raw:
        my_ip = my_ip_raw.split()[0]
    else:
        my_ip = "127.0.0.1"

    # Extract network range
    try:
        subnet = subprocess.getoutput(
            "ip -4 route | grep -m1 'src' | awk '{print $1}'"
        ).strip()
        if not subnet or "/" not in subnet:
            subnet = my_ip.rsplit(".", 1)[0] + ".0/24"
    except Exception:
        subnet = my_ip.rsplit(".", 1)[0] + ".0/24"

    # ===== 3) LOCAL PORT SCAN =====
    report.append("\n=== LOCAL PORT SCAN (Top Common Ports) ===")
    local_scan = subprocess.getoutput(f"nmap -T4 --top-ports 20 {my_ip}")
    report.append(local_scan)

    # Parse real open ports
    open_ports = []
    for line in local_scan.splitlines():
        if "/tcp" in line and "open" in line:
            parts = line.split()
            port = parts[0].split("/")[0]
            service = parts[-1] if len(parts) > 2 else "unknown"
            open_ports.append((port, service))

    # ===== 4) NETWORK DEVICE DISCOVERY =====
    report.append(f"\n=== SCANNING NETWORK DEVICES ({subnet}) ===")
    device_scan = subprocess.getoutput(f"nmap -sn {subnet}")
    report.append(device_scan)

    # ===== 5) SECURITY SCORE =====
    report.append("\n=== SECURITY SCORE ===")

    score = 100
    risks = []

    # risky ports rules
    risk_rules = {
        "21": "FTP (insecure, unencrypted)",
        "23": "Telnet (insecure, plaintext)",
        "445": "SMB (wormable vulnerabilities)",
        "3389": "RDP (brute-force risk)",
        "22": "SSH (check for brute force)",
    }

    for port, service in open_ports:
        if port in risk_rules:
            risks.append(f"⚠ Port {port} open → {risk_rules[port]}")
            score -= 10

    if score < 0:
        score = 0

    report.append(f"Security Score: {score}/100")

    if risks:
        report.append("\nRisks Identified:")
        for r in risks:
            report.append("- " + r)
    else:
        report.append("No major risks found.")

    # ===== Save and display =====
    final_report = "\n".join(report)
    write_log("assessment.txt", final_report)

    # Show preview
    print(final_report[:900])
    print("\n[+] Full Auto-Assessment saved to logs/assessment.txt")

    pause()


def penetration_testing():
    """
    Interactive Penetration Testing Module:
    - User chooses target
    - Menu of different Nmap scans
    - Each scan saved to logs/pentest.txt
    """
    clear_screen()
    print("=== Penetration Testing Module ===\n")

    target = input(
        "Enter Target IP or Network (e.g., 192.168.1.10 or 192.168.1.0/24): "
    ).strip()

    if not target:
        print("[!] No target entered!")
        pause()
        return

    while True:
        clear_screen()
        print(f"[*] Target: {target}\n")
        print("1) Quick Scan (fast, common ports)")
        print("2) Full Scan (slow, all ports)")
        print("3) Service & Version Detection (-sV)")
        print("4) OS Detection (-O)")
        print("5) Scan All Ports (1–65535)")
        print("0) Back to main menu\n")

        choice = input("Select option: ").strip()

        if choice == "1":
            cmd = f"nmap -T4 {target}"
            scan_type = "Quick Scan"

        elif choice == "2":
            cmd = f"nmap -T4 -p- {target}"
            scan_type = "Full Scan"

        elif choice == "3":
            cmd = f"nmap -T4 -sV {target}"
            scan_type = "Service & Version Detection"

        elif choice == "4":
            cmd = f"nmap -T4 -O {target}"
            scan_type = "OS Detection"

        elif choice == "5":
            cmd = f"nmap -T4 -p1-65535 {target}"
            scan_type = "All Ports Scan"

        elif choice == "0":
            return

        else:
            print("[!] Invalid option!")
            pause()
            continue

        # Execute scan
        clear_screen()
        print(f"[*] Running {scan_type}...\n")
        result = subprocess.getoutput(cmd)

        # Preview
        print(result[:700])
        print("\n[+] Full scan output saved to logs/pentest.txt")

        # Save to log
        write_log("pentest.txt", f"[{scan_type}] Target: {target}\n{result}")

        pause()


def forensics_module():
    """
    Basic Forensics Module:
    - Create case directory
    - Collect system information
    - Collect network information
    - Capture short network traffic sample (PCAP)
    """
    clear_screen()
    print("[*] Digital Forensics Module\n")

    case_name = input("Enter case name (e.g., case01): ").strip()

    if not case_name:
        print("[!] Invalid case name.")
        pause()
        return

    # ===== Create case directories =====
    case_path = os.path.join(BASE_DIR, "cases", case_name)
    os.makedirs(case_path, exist_ok=True)

    sys_path = os.path.join(case_path, "system")
    net_path = os.path.join(case_path, "network")
    art_path = os.path.join(case_path, "artifacts")

    os.makedirs(sys_path, exist_ok=True)
    os.makedirs(net_path, exist_ok=True)
    os.makedirs(art_path, exist_ok=True)

    print(f"[+] Case directory created at: {case_path}\n")

    # ===== Collect system info =====
    print("[*] Collecting system information...")
    system_info = subprocess.getoutput("hostnamectl")
    processes = subprocess.getoutput("ps aux")
    users = subprocess.getoutput("who")
    kernel_logs = subprocess.getoutput("dmesg | tail -n 50")

    with open(os.path.join(sys_path, "system_info.txt"), "w") as f:
        f.write(system_info)

    with open(os.path.join(sys_path, "process_list.txt"), "w") as f:
        f.write(processes)

    with open(os.path.join(sys_path, "users.txt"), "w") as f:
        f.write(users)

    with open(os.path.join(sys_path, "kernel_logs.txt"), "w") as f:
        f.write(kernel_logs)

    print("[+] System evidence collected.\n")

    # ===== Collect network info =====
    print("[*] Collecting network information...")

    arp_table = subprocess.getoutput("arp -a")
    routing_table = subprocess.getoutput("ip route")
    sockets = subprocess.getoutput("ss -tunap")

    with open(os.path.join(net_path, "arp_table.txt"), "w") as f:
        f.write(arp_table)

    with open(os.path.join(net_path, "routing_table.txt"), "w") as f:
        f.write(routing_table)

    with open(os.path.join(net_path, "open_sockets.txt"), "w") as f:
        f.write(sockets)

    print("[+] Network evidence collected.\n")

    # ===== Capture PCAP (10 seconds) =====
    print("[*] Capturing 10-second network traffic sample...")

    pcap_path = os.path.join(art_path, "capture.pcap")
    subprocess.getoutput(f"tshark -a duration:10 -w {pcap_path}")

    print(f"[+] PCAP saved to: {pcap_path}\n")

    print("[*] Forensics Collection Complete!")
    write_log("forensics.txt", f"Forensics case created: {case_name}")

    pause()


def incident_response():
    """
    Incident Response Module:
    - Disconnect network
    - Show suspicious processes
    - Kill process by PID
    - Backup important logs
    """
    clear_screen()
    print("=== Incident Response Module ===\n")

    while True:
        print("1) Disconnect network (Emergency isolation)")
        print("2) Show suspicious processes")
        print("3) Kill process by PID")
        print("4) Backup important logs")
        print("0) Back to main menu\n")

        choice = input("Select option: ").strip()

        # ===== 1) Disconnect Network =====
        if choice == "1":
            print("\n[*] Disconnecting network interfaces...")
            subprocess.getoutput("nmcli networking off")
            print("[+] Network disconnected.")
            write_log("incident_response.txt", "Network disconnected for isolation.")
            pause()

        # ===== 2) Show suspicious processes =====
        elif choice == "2":
            print("\n[*] Listing running processes (top suspicious)...\n")
            procs = subprocess.getoutput("ps aux --sort=-%cpu | head -n 15")
            print(procs)
            write_log("incident_response.txt", "Checked running processes.")
            pause()

        # ===== 3) Kill process =====
        elif choice == "3":
            pid = input("Enter PID to kill: ").strip()
            if pid.isdigit():
                subprocess.getoutput(f"kill -9 {pid}")
                print(f"[+] Process {pid} terminated.")
                write_log("incident_response.txt", f"Killed process PID {pid}.")
            else:
                print("[!] Invalid PID.")
            pause()

        # ===== 4) Backup logs =====
        elif choice == "4":
            backup_dir = os.path.join(BASE_DIR, "incident_backups")
            os.makedirs(backup_dir, exist_ok=True)

            subprocess.getoutput(f"cp -r /var/log {backup_dir}/logs_backup")
            print(f"[+] Logs backed up to {backup_dir}/logs_backup")
            write_log("incident_response.txt", "System logs backed up.")
            pause()

        elif choice == "0":
            return

        else:
            print("[!] Invalid option.")
            pause()


def ai_analysis():
    """
    AI Threat Analysis Module:
    - Runs external ML model to classify network traffic
    - Uses your existing project: /home/kali/ai-detector
    """
    clear_screen()
    print("=== AI Threat Analysis Module ===\n")

    venv_python = "/home/kali/ai-detector/venv/bin/python"
    predict_script = "/home/kali/ai-detector/src/predict.py"

    if not os.path.exists(venv_python):
        print("[!] AI virtual environment not found.")
        pause()
        return

    if not os.path.exists(predict_script):
        print("[!] AI prediction script not found.")
        pause()
        return

    print("[*] Running AI threat detection...\n")

    # Run the prediction script inside the venv
    result = subprocess.getoutput(f"{venv_python} {predict_script}")
    print(result)

    # Save output to log
    write_log("ai_analysis.txt", result)

    pause()
    
def ai_threat_pipeline():
    """
    End-to-End AI Pipeline:
    - Uses latest PCAP from Forensics
    - Extracts features
    - Runs AI prediction
    """

    clear_screen()
    print("=== AI Threat Analysis (Automated) ===\n")

    venv_python = "/home/kali/ai-detector/venv/bin/python"
    extract_script = "/home/kali/ai-detector/src/extract_features.py"
    predict_script = "/home/kali/ai-detector/src/predict.py"

    # Sanity checks
    for path in [venv_python, extract_script, predict_script]:
        if not os.path.exists(path):
            print(f"[!] Missing required component: {path}")
            pause()
            return

    print("[*] Extracting features from latest PCAP...\n")
    extract_out = subprocess.getoutput(f"{venv_python} {extract_script}")
    print(extract_out)

    print("\n[*] Running AI prediction...\n")
    predict_out = subprocess.getoutput(f"{venv_python} {predict_script}")
    print(predict_out)

    # ✅ HERE — تفسير النتيجة
    if "PortScan" in predict_out or "Attack" in predict_out or "Suspicious" in predict_out:
        verdict = "\n🚨 ALERT: Suspicious network activity detected!"
    else:
        verdict = "\n✅ STATUS: Network traffic appears NORMAL."

    print(verdict)

    # Save to log
    write_log("ai_analysis.txt", extract_out + "\n" + predict_out + verdict)

    pause()




def generate_report():
    """
    Simple combined report.
    It will read all logs and merge them into final_report.txt.
    """
    clear_screen()
    print("[*] Generating final combined report...\n")

    final_path = os.path.join(LOG_DIR, "final_report.txt")

    with open(final_path, "w") as final:
        final.write("=== Cybersecurity USB Toolkit – Final Report ===\n")
        final.write(f"Generated at: {datetime.now()}\n")
        final.write("=" * 60 + "\n\n")

        for fname in [
            "assessment.txt",
            "pentest.txt",
            "forensics.txt",
            "incident_response.txt",
            "ai_analysis.txt",
        ]:
            path = os.path.join(LOG_DIR, fname)
            if os.path.exists(path):
                final.write(f"\n\n--- {fname} ---\n")
                with open(path, "r") as f:
                    final.write(f.read())
            else:
                final.write(f"\n\n--- {fname} ---\nNo data available yet.\n")

    print(f"[+] Final report generated at: {final_path}")
    pause()


# ================== MAIN MENU LOOP ==================

def main_menu():
    while True:
        clear_screen()
        print("=== Cybersecurity USB Toolkit ===")
        print("1) Auto Assessment")
        print("2) Penetration Testing")
        print("3) Forensics Module")
        print("4) Incident Response")
        print("5) AI Threat Analysis (Automated)")
        print("6) Generate Final Report")
        print("0) Exit")
        print("===============================\n")

        choice = input("Select an option: ").strip()

        if choice == "1":
            auto_assessment()
        elif choice == "2":
            penetration_testing()
        elif choice == "3":
            forensics_module()
        elif choice == "4":
            incident_response()
        elif choice == "5":
            ai_threat_pipeline()
        elif choice == "6":
            generate_report()
        elif choice == "0":
            print("\n[+] Exiting. Goodbye!")
            break
        else:
            print("\n[!] Invalid choice, please try again.")
            pause()


if __name__ == "__main__":
    main_menu()
