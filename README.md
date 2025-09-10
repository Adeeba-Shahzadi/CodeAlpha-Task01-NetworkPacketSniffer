🐍 Network Packet Sniffer (Python + Tkinter)

A simple yet powerful Network Packet Sniffer built in Python using Scapy for packet capture and Tkinter for a user-friendly GUI.
This tool allows you to capture, analyze, and visualize live network traffic with protocol-based filtering and detailed packet insights.

---

📌 Overview

The Packet Sniffer provides an interactive interface to monitor network traffic in real time.

It includes features like:

Capture live network packets (TCP, UDP, ICMP, and others)

Real-time packet details with timestamps

Protocol-wise traffic summary (counts of TCP, UDP, ICMP)

Color-coded rows based on protocol

Popup window with full details of a selected packet

Start/Stop packet capture buttons

Protocol filtering options

This project is designed to help beginners in cybersecurity and networking understand how packet sniffers work, while also demonstrating GUI integration with Python.

---

🎮 How to Use

Run the script using Python:

python packet_sniffer.py


Click ▶ Start Capture to begin sniffing packets.

Network packets will appear in the Packet Details table.

Select a packet to view its full details in a popup window.

Use ⏹ Stop Capture to stop sniffing.

Filter packets by protocol (All, TCP, UDP, ICMP) using the dropdown menu.

---

🧠 Features

Live Capture: Sniffs packets in real time

Protocol Filters: View specific traffic (TCP/UDP/ICMP)

Color-Coded Rows: Easy identification of packet type

Detailed Analysis: Shows IPs, ports, TTL, flags, lengths, etc.

Popup Packet Viewer: Click any packet for full details

User-Friendly GUI: Built with Tkinter

---

🛠 Requirements

Python 3.8+ (recommended for compatibility)

Scapy (for packet sniffing and analysis)

Tkinter (for GUI interface, comes pre-installed with Python on most systems)

Threading & Collections (standard Python libraries, no extra installation needed)

Operating System: Works on Windows, Linux, or macOS (requires network access permissions)