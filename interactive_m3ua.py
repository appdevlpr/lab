#!/usr/bin/env python3
"""
Interactive M3UA Scanner - User-controlled SS7 network integration
"""

import socket
import struct
import asyncio
import argparse
import questionary
from typing import Dict, List, Optional
from dataclasses import dataclass
import logging
from enum import Enum

@dataclass
class DiscoveredNode:
    ip: str
    port: int
    state_machine_supported: bool
    vendor: str
    point_codes: List[str]
    capabilities: List[str]
    security_level: str
    connection_quality: float  # 0.0 to 1.0

class ConnectionDecision(Enum):
    CONNECT = 1
    SKIP = 2
    SCAN_DEEPER = 3
    ABORT = 4

class InteractiveM3UAScanner:
    def __init__(self):
        self.discovered_nodes = []
        self.active_connections = []
        self.user_decisions = {}
        
    async def interactive_scan(self, target: str):
        """Main interactive scanning workflow"""
        print("🔍 Starting M3UA Network Discovery...")
        
        # Phase 1: Discovery
        nodes = await self.discover_m3ua_nodes(target)
        
        if not nodes:
            print("❌ No M3UA nodes discovered.")
            return
            
        # Phase 2: Present discovery results
        await self.present_discovery_results(nodes)
        
        # Phase 3: Interactive connection decisions
        await self.handle_connection_decisions(nodes)
        
        # Phase 4: Execute user decisions
        await self.execute_connections()
        
        # Phase 5: Generate interactive report
        await self.generate_interactive_report()

    async def discover_m3ua_nodes(self, target: str) -> List[DiscoveredNode]:
        """Discover M3UA nodes with detailed fingerprinting"""
        print(f"📡 Scanning {target} for M3UA nodes...")
        
        # Simulated discovery - replace with real scanning logic
        discovered = [
            DiscoveredNode(
                ip="10.0.1.100", port=2905,
                state_machine_supported=True,
                vendor="Ericsson",
                point_codes=["1-1-1", "1-1-2"],
                capabilities=["MAP", "CAP", "SMS"],
                security_level="MEDIUM",
                connection_quality=0.8
            ),
            DiscoveredNode(
                ip="10.0.1.101", port=2904, 
                state_machine_supported=True,
                vendor="Huawei",
                point_codes=["2-1-1", "2-1-3"],
                capabilities=["MAP", "ISUP", "LOCATION"],
                security_level="HIGH",
                connection_quality=0.6
            ),
            DiscoveredNode(
                ip="10.0.1.102", port=2906,
                state_machine_supported=False,
                vendor="Unknown",
                point_codes=[],
                capabilities=[],
                security_level="LOW", 
                connection_quality=0.9
            )
        ]
        
        print(f"✅ Discovered {len(discovered)} potential M3UA nodes")
        return discovered

    async def present_discovery_results(self, nodes: List[DiscoveredNode]):
        """Present discovery results in an interactive format"""
        print("\n" + "="*80)
        print("🎯 M3UA NODE DISCOVERY RESULTS")
        print("="*80)
        
        for i, node in enumerate(nodes, 1):
            print(f"\n📊 Node #{i}: {node.ip}:{node.port}")
            print(f"   Vendor: {node.vendor}")
            print(f"   M3UA State Machine: {'✅ Supported' if node.state_machine_supported else '❌ Not Supported'}")
            print(f"   Point Codes: {', '.join(node.point_codes) if node.point_codes else 'None detected'}")
            print(f"   Capabilities: {', '.join(node.capabilities) if node.capabilities else 'Basic M3UA'}")
            print(f"   Security Level: {node.security_level}")
            print(f"   Connection Quality: {node.connection_quality:.1%}")
            
            # Risk assessment
            risk = self.assess_connection_risk(node)
            print(f"   Risk Level: {risk}")

    def assess_connection_risk(self, node: DiscoveredNode) -> str:
        """Assess risk level for connection attempt"""
        if not node.state_machine_supported:
            return "🟢 LOW - Basic M3UA only"
        elif node.security_level == "HIGH":
            return "🟡 MEDIUM - Strong security controls"
        elif node.security_level == "LOW":
            return "🔴 HIGH - Minimal security controls"
        else:
            return "🟡 MEDIUM - Standard security"

    async def handle_connection_decisions(self, nodes: List[DiscoveredNode]):
        """Interactive decision making for each discovered node"""
        print("\n" + "="*80)
        print("🤔 CONNECTION DECISION PHASE")
        print("="*80)
        
        for i, node in enumerate(nodes, 1):
            print(f"\n--- Decision for Node #{i}: {node.ip}:{node.port} ---")
            
            # Skip nodes that don't support state machine
            if not node.state_machine_supported:
                print("❌ Skipping - M3UA state machine not supported")
                self.user_decisions[node.ip] = ConnectionDecision.SKIP
                continue
            
            decision = await self.prompt_user_decision(node)
            self.user_decisions[node.ip] = decision
            
            if decision == ConnectionDecision.ABORT:
                print("🛑 Scan aborted by user")
                return

    async def prompt_user_decision(self, node: DiscoveredNode) -> ConnectionDecision:
        """Prompt user for connection decision with detailed options"""
        
        choices = [
            {"name": "✅ Connect to this node", "value": ConnectionDecision.CONNECT},
            {"name": "⏭️  Skip this node", "value": ConnectionDecision.SKIP},
            {"name": "🔍 Scan this node deeper", "value": ConnectionDecision.SCAN_DEEPER},
            {"name": "🛑 Abort entire scan", "value": ConnectionDecision.ABORT}
        ]
        
        # Use questionary for interactive prompts
        try:
            decision = await questionary.select(
                f"What would you like to do with {node.ip}:{node.port}?",
                choices=choices
            ).unsafe_ask_async()
            
            return decision
        except ImportError:
            # Fallback to simple input if questionary not available
            return await self.fallback_prompt(node)

    async def fallback_prompt(self, node: DiscoveredNode) -> ConnectionDecision:
        """Fallback prompt without questionary dependency"""
        print("\nAvailable actions:")
        print("1. Connect to this node")
        print("2. Skip this node") 
        print("3. Scan this node deeper")
        print("4. Abort entire scan")
        
        while True:
            choice = input(f"Enter choice (1-4) for {node.ip}:{node.port}: ").strip()
            if choice == "1":
                return ConnectionDecision.CONNECT
            elif choice == "2":
                return ConnectionDecision.SKIP
            elif choice == "3":
                return ConnectionDecision.SCAN_DEEPER
            elif choice == "4":
                return ConnectionDecision.ABORT
            else:
                print("Invalid choice. Please enter 1-4.")

    async def execute_connections(self):
        """Execute user-approved connections"""
        connect_nodes = [ip for ip, decision in self.user_decisions.items() 
                        if decision == ConnectionDecision.CONNECT]
        
        if not connect_nodes:
            print("\n⚠️  No nodes selected for connection.")
            return
            
        print(f"\n🔌 Establishing connections to {len(connect_nodes)} node(s)...")
        
        for ip in connect_nodes:
            success = await self.establish_m3ua_connection(ip)
            if success:
                print(f"✅ Successfully connected to {ip}")
            else:
                print(f"❌ Failed to connect to {ip}")

    async def establish_m3ua_connection(self, ip: str) -> bool:
        """Establish M3UA connection with user confirmation at each step"""
        print(f"\n🔄 Establishing M3UA connection to {ip}...")
        
        steps = [
            ("SCTP Association", self.establish_sctp_association),
            ("ASP UP Sequence", self.send_asp_up),
            ("ASP ACTIVE Sequence", self.send_asp_active),
            ("Service Discovery", self.discover_services)
        ]
        
        for step_name, step_func in steps:
            print(f"   ⏳ Performing: {step_name}")
            
            # Ask for confirmation before each major step
            if not await self.confirm_step(step_name, ip):
                print(f"   ⏸️  Step skipped by user: {step_name}")
                return False
                
            success = await step_func(ip)
            if not success:
                print(f"   ❌ Failed at: {step_name}")
                return False
            else:
                print(f"   ✅ Completed: {step_name}")
                
        return True

    async def confirm_step(self, step_name: str, ip: str) -> bool:
        """Confirm each connection step with the user"""
        try:
            response = await questionary.select(
                f"Proceed with {step_name} on {ip}?",
                choices=[
                    {"name": "✅ Yes, continue", "value": True},
                    {"name": "⏹️  No, stop here", "value": False},
                    {"name": "🔍 Show step details", "value": "details"}
                ]
            ).unsafe_ask_async()
            
            if response == "details":
                self.show_step_details(step_name)
                return await self.confirm_step(step_name, ip)
            else:
                return response
                
        except ImportError:
            # Fallback confirmation
            response = input(f"Proceed with {step_name} on {ip}? (y/n/details): ").strip().lower()
            if response == 'details':
                self.show_step_details(step_name)
                return await self.confirm_step(step_name, ip)
            return response in ['y', 'yes']

    def show_step_details(self, step_name: str):
        """Show technical details about each step"""
        details = {
            "SCTP Association": "Establishes reliable transport connection using Stream Control Transmission Protocol",
            "ASP UP Sequence": "M3UA Application Server Process registration with remote node",
            "ASP ACTIVE Sequence": "Activates traffic handling and prepares for SS7 message exchange", 
            "Service Discovery": "Probes for available SS7 services (MAP, CAP, ISUP, etc.)"
        }
        print(f"\n📋 {step_name} Details:")
        print(f"   {details.get(step_name, 'No details available')}")

    async def establish_sctp_association(self, ip: str) -> bool:
        """Establish SCTP association (simulated)"""
        await asyncio.sleep(1)  # Simulate connection time
        return True

    async def send_asp_up(self, ip: str) -> bool:
        """Send M3UA ASP UP message (simulated)"""
        await asyncio.sleep(0.5)
        return True

    async def send_asp_active(self, ip: str) -> bool:
        """Send M3UA ASP ACTIVE message (simulated)""" 
        await asyncio.sleep(0.5)
        return True

    async def discover_services(self, ip: str) -> bool:
        """Discover available SS7 services (simulated)"""
        await asyncio.sleep(1)
        return True

    async def generate_interactive_report(self):
        """Generate comprehensive interactive report"""
        print("\n" + "="*80)
        print("📊 INTERACTIVE SCAN REPORT")
        print("="*80)
        
        connected_nodes = [ip for ip, decision in self.user_decisions.items() 
                          if decision == ConnectionDecision.CONNECT]
        skipped_nodes = [ip for ip, decision in self.user_decisions.items() 
                        if decision == ConnectionDecision.SKIP]
        
        print(f"\n📈 Scan Statistics:")
        print(f"   • Total nodes discovered: {len(self.user_decisions)}")
        print(f"   • Nodes connected: {len(connected_nodes)}")
        print(f"   • Nodes skipped: {len(skipped_nodes)}")
        
        if connected_nodes:
            print(f"\n🔗 Connected Nodes:")
            for ip in connected_nodes:
                print(f"   • {ip} - ✅ Active")
                
        # Offer to save report
        if await questionary.confirm("Save detailed report to file?").unsafe_ask_async():
            self.save_detailed_report()

    def save_detailed_report(self):
        """Save detailed scan report"""
        report = self.generate_text_report()
        with open("m3ua_scan_report.txt", "w") as f:
            f.write(report)
        print("✅ Report saved as 'm3ua_scan_report.txt'")

    def generate_text_report(self) -> str:
        """Generate detailed text report"""
        report = []
        report.append("M3UA Interactive Scan Report")
        report.append("=" * 50)
        
        for ip, decision in self.user_decisions.items():
            report.append(f"\nNode: {ip}")
            report.append(f"Decision: {decision.name}")
            report.append(f"Timestamp: {asyncio.get_event_loop().time()}")
            
        return "\n".join(report)

# Enhanced main function with interactive features
async def main():
    parser = argparse.ArgumentParser(description="Interactive M3UA Scanner")
    parser.add_argument("target", help="Target IP or network range")
    parser.add_argument("--auto", action="store_true", help="Auto-connect to all nodes (non-interactive)")
    parser.add_argument("--safe", action="store_true", help="Safe mode - no actual connections")
    
    args = parser.parse_args()
    
    # Display security warning
    print("⚡ SECURITY WARNING ⚡")
    print("This tool is for authorized security testing only!")
    print("Unauthorized use may violate laws and regulations.")
    
    if not args.auto:
        confirm = await questionary.confirm(
            "Do you have authorization to scan this target?",
            default=False
        ).unsafe_ask_async()
        
        if not confirm:
            print("🛑 Scan aborted - authorization required.")
            return
    
    # Initialize scanner
    scanner = InteractiveM3UAScanner()
    
    # Start interactive scan
    await scanner.interactive_scan(args.target)
    
    # Offer follow-up actions
    await offer_followup_actions()

async def offer_followup_actions():
    """Offer additional actions after scan completion"""
    choices = [
        {"name": "🔄 Rescan network", "value": "rescan"},
        {"name": "📋 View connection logs", "value": "logs"},
        {"name": "🔧 Test specific services", "value": "test"},
        {"name": "🚪 Exit", "value": "exit"}
    ]
    
    action = await questionary.select(
        "What would you like to do next?",
        choices=choices
    ).unsafe_ask_async()
    
    if action == "test":
        await offer_service_tests()

async def offer_service_tests():
    """Offer specific SS7 service tests"""
    tests = [
        "MAP Location Query Test",
        "SMS Delivery Test", 
        "Call Routing Test",
        "Subscriber Info Query",
        "Network Topology Discovery"
    ]
    
    selected = await questionary.checkbox(
        "Select services to test:",
        choices=tests
    ).unsafe_ask_async()
    
    print(f"Selected tests: {selected}")

if __name__ == "__main__":
    # Install questionary if not available
    try:
        import questionary
    except ImportError:
        print("Installing questionary for interactive prompts...")
        import subprocess
        subprocess.check_call(["pip", "install", "questionary"])
        import questionary
    
    asyncio.run(main())

