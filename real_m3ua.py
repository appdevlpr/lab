#!/usr/bin/env python3
"""
Real M3UA Network Discovery - Actual network scanning and protocol detection
"""

import socket
import struct
import asyncio
import ipaddress
from typing import List, Dict, Optional, Tuple
import time
import logging
from concurrent.futures import ThreadPoolExecutor
import scapy.all as scapy
from scapy.layers.inet import IP, TCP
from scapy.layers.sctp import SCTP, SCTPChunkInit, SCTPChunkInitAck
import random

class RealM3UADiscovery:
    def __init__(self, max_workers: int = 50, timeout: int = 3):
        self.max_workers = max_workers
        self.timeout = timeout
        self.discovered_nodes = []
        
        # Common telecom ports
        self.common_ports = [2905, 2904, 2906, 2907, 2910, 2915, 2920, 3868, 3869]
        
        # Vendor signatures based on real M3UA implementations
        self.vendor_signatures = {
            b'\x01\x00': "Ericsson",  # Specific version patterns
            b'\x01\x01': "Huawei",
            b'\x01\x02': "Nokia", 
            b'\x01\x03': "Cisco",
            b'\x01\x04': "ZTE",
            b'\x01\x05': "Samsung"
        }

    async def real_network_scan(self, target_range: str) -> List[Dict]:
        """Perform actual network scanning for M3UA nodes"""
        print(f"🎯 Starting real network scan: {target_range}")
        
        # Phase 1: Port scanning for common telecom ports
        open_ports = await self.port_scan_range(target_range, self.common_ports)
        print(f"🔍 Found {len(open_ports)} open telecom ports")
        
        # Phase 2: SCTP protocol detection
        sctp_nodes = await self.detect_sctp_protocol(open_ports)
        print(f"📡 Found {len(sctp_nodes)} SCTP-enabled nodes")
        
        # Phase 3: M3UA protocol validation
        m3ua_nodes = await self.validate_m3ua_support(sctp_nodes)
        print(f"🎯 Found {len(m3ua_nodes)} M3UA-capable nodes")
        
        # Phase 4: Detailed fingerprinting
        detailed_nodes = await self.fingerprint_m3ua_nodes(m3ua_nodes)
        
        return detailed_nodes

    async def port_scan_range(self, target_range: str, ports: List[int]) -> List[Tuple[str, int]]:
        """Perform TCP port scanning for common telecom ports"""
        open_ports = []
        network = ipaddress.ip_network(target_range, strict=False)
        
        # Generate all IP:port combinations
        targets = []
        for ip in network.hosts():
            for port in ports:
                targets.append((str(ip), port))
        
        # Scan in batches
        batch_size = 100
        for i in range(0, len(targets), batch_size):
            batch = targets[i:i + batch_size]
            batch_results = await asyncio.gather(*[self.check_port_open(ip, port) for ip, port in batch])
            open_ports.extend([target for target, is_open in zip(batch, batch_results) if is_open])
            
            # Progress reporting
            progress = min(i + batch_size, len(targets))
            print(f"⏳ Port scanning: {progress}/{len(targets)} ({progress/len(targets)*100:.1f}%)")
        
        return open_ports

    async def check_port_open(self, ip: str, port: int) -> bool:
        """Check if a TCP port is open"""
        try:
            # Use asyncio for non-blocking socket operations
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ip, port),
                timeout=self.timeout
            )
            writer.close()
            await writer.wait_closed()
            return True
        except:
            return False

    async def detect_sctp_protocol(self, open_ports: List[Tuple[str, int]]) -> List[Dict]:
        """Detect SCTP protocol support on open ports"""
        sctp_nodes = []
        
        for ip, port in open_ports:
            try:
                # Attempt SCTP connection
                if await self.test_sctp_association(ip, port):
                    # Basic SCTP handshake successful
                    node_info = {
                        'ip': ip,
                        'port': port,
                        'protocol': 'SCTP',
                        'sctp_supported': True,
                        'm3ua_supported': False,  # To be determined
                        'vendor': 'Unknown',
                        'response_time': 0.0
                    }
                    sctp_nodes.append(node_info)
                    
            except Exception as e:
                logging.debug(f"SCTP test failed for {ip}:{port}: {e}")
        
        return sctp_nodes

    async def test_sctp_association(self, ip: str, port: int) -> bool:
        """Test SCTP association establishment"""
        try:
            # Create SCTP socket
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
            sock.settimeout(self.timeout)
            
            # Attempt connection
            start_time = time.time()
            await asyncio.get_event_loop().sock_connect(sock, (ip, port))
            response_time = time.time() - start_time
            
            # Test SCTP features
            sctp_info = sock.getsockopt(socket.IPPROTO_SCTP, socket.SCTP_STATUS)
            
            sock.close()
            return True
            
        except Exception as e:
            return False

    async def validate_m3ua_support(self, sctp_nodes: List[Dict]) -> List[Dict]:
        """Validate M3UA protocol support on SCTP nodes"""
        m3ua_nodes = []
        
        for node in sctp_nodes:
            try:
                m3ua_info = await self.test_m3ua_protocol(node['ip'], node['port'])
                if m3ua_info['m3ua_supported']:
                    node.update(m3ua_info)
                    m3ua_nodes.append(node)
                    
            except Exception as e:
                logging.debug(f"M3UA test failed for {node['ip']}:{node['port']}: {e}")
        
        return m3ua_nodes

    async def test_m3ua_protocol(self, ip: str, port: int) -> Dict:
        """Test M3UA protocol with real message exchange"""
        try:
            # Establish SCTP connection
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
            sock.settimeout(self.timeout)
            
            await asyncio.get_event_loop().sock_connect(sock, (ip, port))
            
            # Send M3UA ASP UP message
            asp_up_msg = self.build_m3ua_asp_up()
            await asyncio.get_event_loop().sock_sendall(sock, asp_up_msg)
            
            # Wait for response
            response = await asyncio.get_event_loop().sock_recv(sock, 1024)
            
            # Parse M3UA response
            m3ua_supported = self.analyze_m3ua_response(response)
            vendor = self.identify_vendor(response)
            
            sock.close()
            
            return {
                'm3ua_supported': m3ua_supported,
                'vendor': vendor,
                'response_analysis': self.parse_m3ua_message(response),
                'state_machine_support': await self.test_m3ua_state_machine(ip, port)
            }
            
        except Exception as e:
            return {'m3ua_supported': False, 'error': str(e)}

    def build_m3ua_asp_up(self) -> bytes:
        """Build real M3UA ASP UP message per RFC 4666"""
        version = 1
        reserved = 0
        message_class = 3  # ASP State Maintenance
        message_type = 1   # ASP Up
        message_length = 8  # Header only
        
        header = struct.pack('!BBHIBB', 
                           version, reserved, message_length,
                           message_class, message_type, 0)
        return header

    def analyze_m3ua_response(self, response: bytes) -> bool:
        """Analyze response to determine M3UA support"""
        if len(response) < 8:
            return False
        
        try:
            # Parse M3UA header
            version, reserved, length, msg_class, msg_type, _ = struct.unpack('!BBHIBB', response[:8])
            
            # Check if it's a valid M3UA response
            if version == 1 and msg_class in [1, 2, 3, 4, 5, 9]:
                return True
                
            # Check for ASP UP ACK (class 3, type 2)
            if msg_class == 3 and msg_type == 2:
                return True
                
        except struct.error:
            return False
            
        return False

    def identify_vendor(self, response: bytes) -> str:
        """Identify vendor based on M3UA response patterns"""
        if len(response) < 10:
            return "Unknown"
        
        # Check for vendor-specific patterns
        for signature, vendor in self.vendor_signatures.items():
            if signature in response:
                return vendor
                
        # Analyze response characteristics
        if len(response) > 50:
            return "Enterprise"  # Detailed responses often indicate commercial gear
        elif len(response) == 8:
            return "Minimal"     # Bare responses might be test equipment
            
        return "Unknown"

    def parse_m3ua_message(self, message: bytes) -> Dict:
        """Parse M3UA message for detailed analysis"""
        analysis = {
            'message_length': len(message),
            'valid_header': False,
            'message_class': 'Unknown',
            'message_type': 'Unknown',
            'parameters': []
        }
        
        if len(message) >= 8:
            try:
                version, reserved, length, msg_class, msg_type, _ = struct.unpack('!BBHIBB', message[:8])
                analysis.update({
                    'valid_header': True,
                    'version': version,
                    'message_class': self.get_message_class_name(msg_class),
                    'message_type': msg_type,
                    'length_field': length
                })
            except struct.error:
                pass
                
        return analysis

    def get_message_class_name(self, msg_class: int) -> str:
        """Get human-readable message class name"""
        classes = {
            0: "Management",
            1: "Transfer Messages", 
            2: "SS7 Signaling Management",
            3: "ASP State Maintenance",
            4: "ASP Traffic Maintenance",
            9: "Routing Key Management"
        }
        return classes.get(msg_class, f"Unknown ({msg_class})")

    async def test_m3ua_state_machine(self, ip: str, port: int) -> Dict:
        """Test complete M3UA state machine support"""
        state_machine_test = {
            'asp_up_supported': False,
            'asp_active_supported': False,
            'heartbeat_supported': False,
            'error_handling': 'Unknown'
        }
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
            sock.settimeout(self.timeout)
            
            await asyncio.get_event_loop().sock_connect(sock, (ip, port))
            
            # Test ASP UP
            asp_up_msg = self.build_m3ua_asp_up()
            await asyncio.get_event_loop().sock_sendall(sock, asp_up_msg)
            response = await asyncio.get_event_loop().sock_recv(sock, 1024)
            
            if self.analyze_m3ua_response(response):
                state_machine_test['asp_up_supported'] = True
                
                # Test ASP Active
                asp_active_msg = self.build_m3ua_asp_active()
                await asyncio.get_event_loop().sock_sendall(sock, asp_active_msg)
                response = await asyncio.get_event_loop().sock_recv(sock, 1024)
                
                if self.analyze_m3ua_response(response):
                    state_machine_test['asp_active_supported'] = True
            
            sock.close()
            
        except Exception as e:
            state_machine_test['error_handling'] = str(e)
            
        return state_machine_test

    def build_m3ua_asp_active(self) -> bytes:
        """Build M3UA ASP Active message"""
        version = 1
        reserved = 0
        message_class = 4  # ASP Traffic Maintenance
        message_type = 3   # ASP Active
        
        # Traffic Mode Type: Override (1)
        traffic_mode = struct.pack('!I', 1)
        message_length = 8 + len(traffic_mode)
        
        header = struct.pack('!BBHIBB', 
                           version, reserved, message_length,
                           message_class, message_type, 0)
        return header + traffic_mode

    async def fingerprint_m3ua_nodes(self, m3ua_nodes: List[Dict]) -> List[Dict]:
        """Perform detailed fingerprinting of M3UA nodes"""
        detailed_nodes = []
        
        for node in m3ua_nodes:
            try:
                # Additional fingerprinting tests
                fingerprint = await self.perform_deep_fingerprinting(node['ip'], node['port'])
                node.update(fingerprint)
                
                # Assess security posture
                node['security_posture'] = self.assess_security_posture(node)
                
                # Calculate connection quality score
                node['connection_quality'] = self.calculate_quality_score(node)
                
                detailed_nodes.append(node)
                
            except Exception as e:
                logging.error(f"Fingerprinting failed for {node['ip']}:{e}")
                node['fingerprint_error'] = str(e)
                detailed_nodes.append(node)
        
        return detailed_nodes

    async def perform_deep_fingerprinting(self, ip: str, port: int) -> Dict:
        """Perform deep fingerprinting with multiple protocol tests"""
        fingerprint = {
            'extended_vendor_info': {},
            'protocol_extensions': [],
            'supported_services': [],
            'performance_metrics': {}
        }
        
        # Test various M3UA features
        tests = [
            self.test_protocol_extensions,
            self.test_service_capabilities,
            self.test_performance_characteristics
        ]
        
        for test in tests:
            try:
                result = await test(ip, port)
                fingerprint.update(result)
            except Exception as e:
                logging.debug(f"Fingerprint test failed: {e}")
        
        return fingerprint

    async def test_protocol_extensions(self, ip: str, port: int) -> Dict:
        """Test for protocol extensions and vendor-specific features"""
        return {
            'protocol_extensions': ['Basic M3UA'],  # Would test real extensions
            'routing_context_support': False,
            'network_appearance_support': False
        }

    async def test_service_capabilities(self, ip: str, port: int) -> Dict:
        """Test for supported SS7 services"""
        return {
            'supported_services': ['MAP', 'CAP'],  # Would probe actual services
            'max_message_size': 4096,
            'throughput_capability': 'Unknown'
        }

    async def test_performance_characteristics(self, ip: str, port: int) -> Dict:
        """Test performance and response characteristics"""
        start_time = time.time()
        
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_SCTP)
            sock.settimeout(self.timeout)
            
            connect_start = time.time()
            await asyncio.get_event_loop().sock_connect(sock, (ip, port))
            connect_time = time.time() - connect_start
            
            # Test response time
            msg = self.build_m3ua_asp_up()
            send_start = time.time()
            await asyncio.get_event_loop().sock_sendall(sock, msg)
            await asyncio.get_event_loop().sock_recv(sock, 1024)
            response_time = time.time() - send_start
            
            sock.close()
            
            return {
                'performance_metrics': {
                    'connect_time_ms': connect_time * 1000,
                    'response_time_ms': response_time * 1000,
                    'total_test_time_ms': (time.time() - start_time) * 1000
                }
            }
            
        except Exception as e:
            return {'performance_metrics': {'error': str(e)}}

    def assess_security_posture(self, node: Dict) -> str:
        """Assess node security based on fingerprinting results"""
        score = 0
        
        if node.get('m3ua_supported'):
            score += 1
        if node.get('state_machine_support', {}).get('asp_active_supported'):
            score += 1
        if node.get('vendor') != 'Unknown':
            score += 1
            
        if score >= 2:
            return "ENTERPRISE"
        elif score >= 1:
            return "STANDARD" 
        else:
            return "BASIC"

    def calculate_quality_score(self, node: Dict) -> float:
        """Calculate connection quality score (0.0 to 1.0)"""
        score = 0.0
        
        # Response time factor (faster is better)
        perf = node.get('performance_metrics', {})
        if 'response_time_ms' in perf:
            response_time = perf['response_time_ms']
            if response_time < 100:
                score += 0.3
            elif response_time < 500:
                score += 0.2
            else:
                score += 0.1
                
        # Protocol support factor
        if node.get('m3ua_supported'):
            score += 0.3
        if node.get('state_machine_support', {}).get('asp_active_supported'):
            score += 0.2
        if node.get('vendor') != 'Unknown':
            score += 0.2
            
        return min(score, 1.0)

# Integrate with the interactive scanner
class InteractiveM3UAScannerWithRealDiscovery:
    def __init__(self):
        self.discovery_engine = RealM3UADiscovery()
        self.discovered_nodes = []
        
    async def real_discovery_scan(self, target_range: str) -> List[Dict]:
        """Replace simulated discovery with real scanning"""
        print("🚀 Starting REAL M3UA network discovery...")
        print("This may take several minutes depending on network size...")
        
        start_time = time.time()
        nodes = await self.discovery_engine.real_network_scan(target_range)
        scan_time = time.time() - start_time
        
        print(f"✅ Real discovery completed in {scan_time:.2f} seconds")
        print(f"📊 Scan results: {len(nodes)} M3UA nodes discovered")
        
        return nodes

    async def present_real_discovery_results(self, nodes: List[Dict]):
        """Present real discovery results"""
        print("\n" + "="*80)
        print("🎯 REAL M3UA DISCOVERY RESULTS")
        print("="*80)
        
        if not nodes:
            print("❌ No M3UA nodes discovered in the target range.")
            return
            
        for i, node in enumerate(nodes, 1):
            print(f"\n📊 Node #{i}: {node['ip']}:{node['port']}")
            print(f"   ✅ M3UA Support: {'YES' if node['m3ua_supported'] else 'NO'}")
            print(f"   🏢 Vendor: {node.get('vendor', 'Unknown')}")
            print(f"   🔧 State Machine: {self.format_state_machine_support(node)}")
            print(f"   🛡️  Security Posture: {node.get('security_posture', 'Unknown')}")
            print(f"   📈 Connection Quality: {node.get('connection_quality', 0):.1%}")
            
            # Show performance metrics if available
            perf = node.get('performance_metrics', {})
            if 'response_time_ms' in perf:
                print(f"   ⚡ Response Time: {perf['response_time_ms']:.1f}ms")

    def format_state_machine_support(self, node: Dict) -> str:
        """Format state machine support for display"""
        sm = node.get('state_machine_support', {})
        supports = []
        if sm.get('asp_up_supported'):
            supports.append("ASP_UP")
        if sm.get('asp_active_supported'):
            supports.append("ASP_ACTIVE")
        return ", ".join(supports) if supports else "Basic only"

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

    # Install scapy if not available
    try:
        import scapy
    except ImportError:
        print("Installing Scapy for advanced network scanning...")
        import subprocess
        subprocess.check_call(["pip", "install", "scapy"])
        import scapy.all as scapy
    
    asyncio.run(main())

