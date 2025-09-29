#!/usr/bin/env python3
"""
M3UA Network Discovery Tool
Author: Appdevlpr
Date: 2025-09-28
Version: 2.0

Description:
This script performs network discovery for M3UA (MTP3 User Adaptation Layer) nodes,
which are common in telecom signaling networks (SS7 over IP). It uses Scapy to
conduct scans and interact with the SCTP and M3UA protocols.

Features:
- Scans IP ranges for open SCTP ports commonly used in telecom.
- Sends M3UA "ASP UP" messages to validate M3UA protocol support.
- Analyzes responses to identify M3UA-capable nodes.
- Provides a summary of discovered nodes with basic fingerprinting.
- Interactive command-line interface.

Requirements:
- Python 3.8+
- Scapy (`pip install scapy`)
- Questionary (`pip install questionary`)

*** SECURITY WARNING ***
This tool is intended for authorized security auditing and network analysis ONLY.
Running this script against networks without explicit permission is illegal in most
jurisdictions. The user assumes all liability for their actions.
Root/administrator privileges are required for Scapy to send/receive packets.
"""

import asyncio
import ipaddress
import logging
import argparse
import time
from typing import List, Dict, Tuple, Optional

# --- Dependency Installation Check ---
try:
    import questionary
except ImportError:
    print("Installing 'questionary' for interactive prompts...")
    import subprocess
    import sys
    subprocess.check_call([sys.executable, "-m", "pip", "install", "questionary"])
    import questionary

try:
    from scapy.all import conf, sr1
    from scapy.layers.inet import IP
    from scapy.layers.sctp import SCTP, SCTPChunkInit, SCTPChunkData
except ImportError:
    print("Installing 'scapy' for network packet manipulation...")
    import subprocess
    import sys
    subprocess.check_call([sys.executable, "-m", "pip", "install", "scapy"])
    from scapy.all import conf, sr1
    from scapy.layers.inet import IP
    from scapy.layers.sctp import SCTP, SCTPChunkInit, SCTPChunkData

# --- M3UA Protocol Layers for Scapy (Simplified version of RFC 4666) ---
from scapy.packet import Packet, bind_layers
from scapy.fields import ByteField, IntField, ShortField, ByteEnumField

class M3UA(Packet):
    """M3UA Common Message Header"""
    name = "M3UA"
    fields_desc = [
        ByteField("version", 1),
        ByteField("reserved", 0),
        ShortField("msg_class", 0),
        ShortField("msg_type", 0),
        IntField("length", None),
    ]

    # Automatically calculate length
    def post_build(self, p, pay):
        if self.length is None:
            l = len(p) + len(pay)
            p = p[:4] + l.to_bytes(4, 'big') + p[8:]
        return p + pay

# Message Classes
MSG_CLASS_MGMT = 0
MSG_CLASS_TRANSFER = 1
MSG_CLASS_SSNM = 2
MSG_CLASS_ASPSM = 3  # ASP State Maintenance
MSG_CLASS_ASPTM = 4  # ASP Traffic Maintenance

# ASPSM Message Types
ASPSM_TYPE = {
    1: "ASPUP",      # ASP Up
    2: "ASPDN",      # ASP Down
    3: "BEAT",       # Heartbeat
    4: "ASPUP_ACK",  # ASP Up Ack
    5: "ASPDN_ACK",  # ASP Down Ack
    6: "BEAT_ACK",   # Heartbeat Ack
}

# ASPTM Message Types
ASPTM_TYPE = {
    1: "ASPAC",      # ASP Active
    2: "ASPIA",      # ASP Inactive
    3: "ASPAC_ACK",  # ASP Active Ack
    4: "ASPIA_ACK",  # ASP Inactive Ack
}

class M3UA_ASP_Up(Packet):
    name = "M3UA ASP Up"
    fields_desc = []

class M3UA_ASP_Up_Ack(Packet):
    name = "M3UA ASP Up Ack"
    fields_desc = []

class M3UA_Error(Packet):
    name = "M3UA Error"
    fields_desc = [IntField("error_code", 0)]

# Bind layers for Scapy to automatically dissect them
bind_layers(SCTPChunkData, M3UA, ppid=3) # M3UA Payload Protocol ID is 3
bind_layers(M3UA, M3UA_ASP_Up, msg_class=MSG_CLASS_ASPSM, msg_type=1)
bind_layers(M3UA, M3UA_ASP_Up_Ack, msg_class=MSG_CLASS_ASPSM, msg_type=4)
bind_layers(M3UA, M3UA_Error, msg_class=MSG_CLASS_MGMT, msg_type=0)

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
# Suppress Scapy's verbose output
conf.verb = 0


class M3UADiscovery:
    """Handles the logic for discovering and fingerprinting M3UA nodes."""

    def __init__(self, timeout: int = 2, workers: int = 50):
        self.timeout = timeout
        self.workers = workers
        # Common M3UA/SIGTRAN ports
        self.common_ports = [2905, 2904, 3868]

    async def scan_target_range(self, target_range: str) -> List[Dict]:
        """
        Orchestrates the entire scan process for a given IP range.
        """
        logging.info(f"Starting network scan for M3UA nodes in range: {target_range}")
        
        try:
            network = ipaddress.ip_network(target_range, strict=False)
            targets = [(str(ip), port) for ip in network.hosts() for port in self.common_ports]
        except ValueError as e:
            logging.error(f"Invalid target range '{target_range}': {e}")
            return []

        logging.info(f"Probing {len(targets)} IP:Port combinations...")

        # Phase 1: Discover open SCTP ports
        sctp_listeners = await self._find_sctp_listeners(targets)
        logging.info(f"Found {len(sctp_listeners)} potential SCTP listeners.")

        if not sctp_listeners:
            return []

        # Phase 2: Validate M3UA support and fingerprint
        logging.info("Validating M3UA support on discovered SCTP ports...")
        m3ua_nodes = await self._validate_and_fingerprint_nodes(sctp_listeners)
        logging.info(f"Confirmed {len(m3ua_nodes)} active M3UA nodes.")
        
        return m3ua_nodes

    async def _run_in_executor(self, func, *args):
        """Runs a synchronous function in a thread pool to avoid blocking asyncio."""
        return await asyncio.get_event_loop().run_in_executor(None, func, *args)
    
    def _probe_sctp_port(self, ip: str, port: int) -> Optional[Tuple[str, int]]:
        """
        Sends an SCTP INIT chunk to a single IP:port and checks for a response.
        This is a synchronous function intended to be run in a thread.
        """
        packet = IP(dst=ip) / SCTP(dport=port, sport=_get_random_sport()) / SCTPChunkInit()
        response = sr1(packet, timeout=self.timeout, verbose=0)
        
        if response and response.haslayer(SCTP) and response[SCTP].haslayer('SCTPChunkInitAck'):
            logging.info(f"SCTP INIT-ACK received from {ip}:{port}")
            return (ip, port)
        return None

    async def _find_sctp_listeners(self, targets: List[Tuple[str, int]]) -> List[Tuple[str, int]]:
        """Asynchronously scans a list of targets for open SCTP ports."""
        tasks = [self._run_in_executor(self._probe_sctp_port, ip, port) for ip, port in targets]
        results = await asyncio.gather(*tasks)
        return [res for res in results if res is not None]

    def _validate_m3ua(self, ip: str, port: int) -> Optional[Dict]:
        """
        Sends an M3UA ASPUP message to an SCTP listener and analyzes the response.
        This is a synchronous function.
        """
        node_info = {'ip': ip, 'port': port, 'm3ua_supported': False, 'vendor_hint': 'Unknown', 'response_type': 'No Response'}
        
        try:
            # Craft the M3UA ASPUP message within an SCTP Data Chunk
            asp_up_msg = IP(dst=ip) / SCTP(dport=port, sport=_get_random_sport()) / SCTPChunkData(ppid=3) / M3UA(msg_class=MSG_CLASS_ASPSM, msg_type=1) / M3UA_ASP_Up()
            
            start_time = time.time()
            response = sr1(asp_up_msg, timeout=self.timeout, verbose=0)
            response_time = (time.time() - start_time) * 1000

            node_info['response_time_ms'] = f"{response_time:.2f}"

            if response and response.haslayer(M3UA):
                m3ua_layer = response[M3UA]
                node_info['m3ua_supported'] = True
                
                # Basic fingerprinting based on response
                if m3ua_layer.msg_class == MSG_CLASS_ASPSM and m3ua_layer.msg_type == 4: # ASPUP_ACK
                    node_info['response_type'] = "ASP UP ACK"
                    node_info['vendor_hint'] = "Standard Compliant"
                elif m3ua_layer.msg_class == MSG_CLASS_MGMT and m3ua_layer.msg_type == 0: # Error
                    node_info['response_type'] = f"Error (Code: {m3ua_layer[M3UA_Error].error_code})"
                    node_info['vendor_hint'] = "Potentially a commercial stack (sends specific errors)"
                else:
                    node_info['response_type'] = f"Unexpected (Class={m3ua_layer.msg_class}, Type={m3ua_layer.msg_type})"
                
                return node_info

        except Exception as e:
            logging.warning(f"Error during M3UA validation for {ip}:{port}: {e}")
            node_info['response_type'] = f"Exception: {e}"

        return node_info if node_info['m3ua_supported'] else None


    async def _validate_and_fingerprint_nodes(self, sctp_listeners: List[Tuple[str, int]]) -> List[Dict]:
        """Asynchronously validates M3UA support on a list of SCTP listeners."""
        tasks = [self._run_in_executor(self._validate_m3ua, ip, port) for ip, port in sctp_listeners]
        results = await asyncio.gather(*tasks)
        return [res for res in results if res is not None]

def _get_random_sport() -> int:
    """Returns a random ephemeral source port."""
    return questionary.random.randint(1024, 65535)

class InteractiveM3UAScanner:
    """Manages the user interface and scan workflow."""
    def __init__(self):
        self.discovery_engine = M3UADiscovery()

    async def run(self):
        """Main interactive loop."""
        print("="*60)
        print("          Welcome to the M3UA Network Discovery Tool")
        print("="*60)
        print("⚡ This tool requires root/administrator privileges to run. ⚡\n")

        while True:
            target_range = await questionary.text(
                "Enter the target IP address or network range (e.g., 192.168.1.10 or 10.0.0.0/24):"
            ).unsafe_ask_async()

            if not target_range:
                break

            confirm = await questionary.confirm(
                f"You are about to scan '{target_range}'. This could be detected by network security systems. "
                "Do you have authorization and wish to proceed?",
                default=False
            ).unsafe_ask_async()

            if not confirm:
                print("🛑 Scan aborted by user.")
                continue
            
            start_time = time.time()
            discovered_nodes = await self.discovery_engine.scan_target_range(target_range)
            scan_time = time.time() - start_time

            self.present_results(discovered_nodes, scan_time)

            go_again = await questionary.confirm("Do you want to perform another scan?").unsafe_ask_async()
            if not go_again:
                break
        
        print("👋 Exiting M3UA Scanner. Goodbye!")

    def present_results(self, nodes: List[Dict], scan_time: float):
        """Displays the scan results in a formatted table."""
        print("\n" + "="*80)
        print(f"✅ Scan Complete in {scan_time:.2f} seconds")
        print("="*80)

        if not nodes:
            print("❌ No M3UA nodes were discovered in the target range.")
            return
        
        print(f"Discovered {len(nodes)} M3UA Node(s):")
        # Header
        print(f"{'IP Address':<18} {'Port':<8} {'Response Time (ms)':<20} {'Response Type':<25} {'Vendor Hint'}")
        print(f"{'-'*18:<18} {'-'*8:<8} {'-'*20:<20} {'-'*25:<25} {'-'*20}")

        for node in sorted(nodes, key=lambda x: x['ip']):
            print(
                f"{node['ip']:<18} "
                f"{node['port']:<8} "
                f"{node.get('response_time_ms', 'N/A'):<20} "
                f"{node.get('response_type', 'N/A'):<25} "
                f"{node.get('vendor_hint', 'N/A')}"
            )
        print("-" * 100)


async def main():
    parser = argparse.ArgumentParser(
        description="M3UA Network Discovery Tool",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Example usage:
  sudo python3 m3ua_scanner.py  (Interactive Mode)
"""
    )
    # This script is primarily interactive, so args are minimal for now.
    args = parser.parse_args()

    scanner = InteractiveM3UAScanner()
    await scanner.run()


if __name__ == "__main__":
    # Check for root privileges, as Scapy needs them for raw socket access.
    import os
    if os.geteuid() != 0:
        print("❌ ERROR: This script requires root/administrator privileges to send raw network packets.")
        print("Please run it with 'sudo python3 m3ua_scanner.py'")
        exit(1)

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\n🛑 Scan interrupted by user. Exiting.")

