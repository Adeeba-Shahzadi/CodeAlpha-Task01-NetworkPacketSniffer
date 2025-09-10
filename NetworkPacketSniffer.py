import tkinter as tk
from tkinter import ttk, messagebox
from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import Counter
import threading
from datetime import datetime

captured_packets = []
sniffing = False

# my colors
COLORS = {
    "background": "#f0f4f8",
    "start_btn": "#5b9cdc",
    "stop_btn": "#BB5050",
    "label": "#003366",
    "tcp": "#cce6ff",
    "udp": "#ccffcc",
    "icmp": "#fff2cc"
}

# Packet analysis
def analyze_packet(packet):
    if not sniffing:
        return
    packet_info = {}
    if packet.haslayer(IP):
        proto = packet[IP].proto
        proto_name = {1: "ICMP", 6: "TCP", 17: "UDP"}.get(proto, "Other")

        packet_info["Time"] = datetime.now().strftime("%H:%M:%S")
        packet_info["Source IP"] = packet[IP].src

        packet_info["Destination IP"] = packet[IP].dst
        packet_info["Protocol"] = proto_name
        packet_info["TTL"] = packet[IP].ttl
        packet_info["Packet Length"] = len(packet)
        packet_info["Flags"] = packet[IP].flags

        if packet.haslayer(TCP):
            packet_info["Source Port"] = packet[TCP].sport
            packet_info["Destination Port"] = packet[TCP].dport
            packet_info["TCP Flags"] = packet[TCP].flags
        elif packet.haslayer(UDP):
            packet_info["Source Port"] = packet[UDP].sport
            packet_info["Destination Port"] = packet[UDP].dport
        elif packet.haslayer(ICMP):
            packet_info["ICMP Type"] = packet[ICMP].type

        captured_packets.append(packet_info)
        app.update_tables(packet_info)

# Sniff thread
def start_sniff():
    global sniffing
    sniffing = True
    try:
        sniff(prn=analyze_packet, store=False, stop_filter=lambda x: not sniffing)
    except Exception as e:
        messagebox.showerror("Error", str(e))

# INterface by tkinter
class PacketSnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Packet Sniffer")
        self.root.geometry("1000x650")
        self.root.configure(bg=COLORS["background"])

        self.font_label = ("Segoe UI", 11, "bold")
        self.font_table = ("Segoe UI", 10)
        self.font_button = ("Segoe UI", 11, "bold")

        btn_frame = tk.Frame(root, bg=COLORS["background"])
        btn_frame.pack(pady=8)

        self.start_btn = tk.Button(btn_frame, text="▶ Start Capture", bg=COLORS["start_btn"], fg="white",
                                   font=self.font_button, width=15, command=self.start_capture)
        self.start_btn.grid(row=0, column=0, padx=5)

        self.stop_btn = tk.Button(btn_frame, text="⏹ Stop Capture", bg=COLORS["stop_btn"], fg="white",
                                  font=self.font_button, width=15, command=self.stop_capture)
        self.stop_btn.grid(row=0, column=1, padx=5)

        # Protocol filter
        tk.Label(root, text="Filter Protocol:", bg=COLORS["background"], fg=COLORS["label"], font=self.font_label).pack(pady=5)
        self.filter_var = tk.StringVar(value="All")
        self.filter_menu = ttk.Combobox(root, textvariable=self.filter_var, values=["All", "ICMP", "TCP", "UDP"], font=self.font_table, width=10)
        self.filter_menu.pack(pady=3)
        self.filter_menu.bind("<<ComboboxSelected>>", lambda e: self.refresh_summary())

        # Summary table 
        tk.Label(root, text="Protocol Summary", bg=COLORS["background"], fg=COLORS["label"], font=self.font_label).pack(pady=5)
        summary_frame = tk.Frame(root)
        summary_frame.pack(fill="x", padx=10, pady=5)

        self.summary_table = ttk.Treeview(summary_frame, columns=("Protocol", "Count"), show="headings", height=2)
        self.summary_table.heading("Protocol", text="Protocol")
        self.summary_table.heading("Count", text="Count")
        self.summary_table.pack(side="left", fill="x", expand=True)

        summary_vsb = ttk.Scrollbar(summary_frame, orient="vertical", command=self.summary_table.yview)
        self.summary_table.configure(yscrollcommand=summary_vsb.set)
        summary_vsb.pack(side="right", fill="y")

        # Packet details
        tk.Label(root, text="Packet Details", bg=COLORS["background"], fg=COLORS["label"], font=self.font_label).pack(pady=5)

        table_frame = tk.Frame(root)
        table_frame.pack(fill="both", expand=True, padx=10, pady=5)

        self.details_table = ttk.Treeview(
            table_frame,
            columns=("Time", "Source IP", "Destination IP", "Protocol", "Source Port", "Destination Port",
                     "TTL", "Length", "Flags", "TCP Flags", "ICMP Type"),
            show="headings", height=10
        )
        for col in self.details_table["columns"]:
            self.details_table.heading(col, text=col)
            self.details_table.column(col, width=100, anchor='center')

        # Scrollbars
        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.details_table.yview)
        hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=self.details_table.xview)
        self.details_table.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.details_table.grid(row=0, column=0, sticky='nsew')
        vsb.grid(row=0, column=1, sticky='ns')
        hsb.grid(row=1, column=0, sticky='ew')
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        self.details_table.bind("<ButtonRelease-1>", self.show_packet_details)

        # Bottom details panel
        self.details_popup = None  # Will create popup when packet clicked

    # Start capture
    def start_capture(self):
        global sniffing
        captured_packets.clear()
        # Destroy popup if open
        if self.details_popup:
            self.details_popup.destroy()
        for row in self.details_table.get_children():
            self.details_table.delete(row)
        for row in self.summary_table.get_children():
            self.summary_table.delete(row)
        threading.Thread(target=start_sniff, daemon=True).start()

    # Stop capture
    def stop_capture(self):
        global sniffing
        sniffing = False
        messagebox.showinfo("Sniffer", "Capture Stopped!")

    # Update table with colors
    def update_tables(self, packet_info):
        values = (
            packet_info.get("Time", ""),
            packet_info.get("Source IP", ""),
            packet_info.get("Destination IP", ""),
            packet_info.get("Protocol", ""),
            packet_info.get("Source Port", ""),
            packet_info.get("Destination Port", ""),
            packet_info.get("TTL", ""),
            packet_info.get("Packet Length", ""),
            packet_info.get("Flags", ""),
            packet_info.get("TCP Flags", ""),
            packet_info.get("ICMP Type", "")
        )
        row_id = self.details_table.insert("", "end", values=values)

        # Apply row color based on protocol
        proto = packet_info.get("Protocol", "")
        if proto == "TCP":
            self.details_table.item(row_id, tags=("tcp",))
        elif proto == "UDP":
            self.details_table.item(row_id, tags=("udp",))
        elif proto == "ICMP":
            self.details_table.item(row_id, tags=("icmp",))

        self.details_table.tag_configure("tcp", background=COLORS["tcp"])
        self.details_table.tag_configure("udp", background=COLORS["udp"])
        self.details_table.tag_configure("icmp", background=COLORS["icmp"])

        self.refresh_summary()

    # Refresh summary
    def refresh_summary(self):
        proto_filter = self.filter_var.get()
        filtered_packets = captured_packets if proto_filter == "All" else [pkt for pkt in captured_packets if pkt.get("Protocol") == proto_filter]
        counts = Counter([pkt.get("Protocol") for pkt in filtered_packets])
        for row in self.summary_table.get_children():
            self.summary_table.delete(row)
        for proto, count in counts.items():
            self.summary_table.insert("", "end", values=(proto, count))

    # Show clicked packet details in popup
    def show_packet_details(self, event):
        selected = self.details_table.focus()
        if selected:
            values = self.details_table.item(selected, 'values')
            details = "\n".join([f"{col}: {val}" for col, val in zip(self.details_table["columns"], values)])

            # If popup already exists, destroy it
            if self.details_popup:
                self.details_popup.destroy()

            # Create new centered popup window
            self.details_popup = tk.Toplevel(self.root)
            self.details_popup.title("Packet Full Details")
            self.details_popup.geometry("400x250+300+150") 
            self.details_popup.configure(bg=COLORS["background"])
            self.details_popup.resizable(False, False)

            # Text widget inside popup
            text_widget = tk.Text(self.details_popup, wrap="word", font=("Segoe UI", 10))
            text_widget.pack(fill="both", expand=True, padx=10, pady=10)
            text_widget.insert(tk.END, details)
            text_widget.config(state="disabled") 

root = tk.Tk()
app = PacketSnifferApp(root)
root.mainloop()
