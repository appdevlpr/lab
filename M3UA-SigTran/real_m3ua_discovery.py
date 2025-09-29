#!/usr/bin/env python3
# real_m3ua_discovery.py

import subprocess
import asyncio
import json
import tempfile
import os
from typing import List, Dict, Optional
import logging

class RealM3UAScanner:
    def __init__(self, scanner_binary: str = "./real_m3ua_scanner"):
        self.scanner_binary = scanner_binary
        self.logger = logging.getLogger('real_m3ua_scanner')
        
    async def scan_single_target(self, ip: str, port: int, timeout: int = 30) -> Dict:
        """Scan a single target using the real M3UA scanner"""
        try:
            self.logger.info(f"Scanning {ip}:{port} with real M3UA implementation...")
            
            # Run the C scanner with timeout
            process = await asyncio.create_subprocess_exec(
                self.scanner_binary, ip, str(port),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )
            
            try:
                stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
                
                # Parse output to determine results
                output = stdout.decode('utf-8', errors='ignore')
                error_output = stderr.decode('utf-8', errors='ignore')
                
                return self.parse_scanner_output(ip, port, output, error_output, process.returncode)
                
            except asyncio.TimeoutError:
                process.terminate()
                await asyncio.sleep(2)
                if process.returncode is None:
                    process.kill()
                
                return {
                    'ip': ip,
                    'port': port,
                    'status': 'timeout',
                    'm3ua_supported': False,
                    'error': 'Scan timed out'
                }
                
        except Exception as e:
            self.logger.error(f"Scan failed for {ip}:{port}: {e}")
            return {
                'ip': ip,
                'port': port,
                'status': 'error',
                'm3ua_supported': False,
                'error': str(e)
            }
    
    def parse_scanner_output(self, ip: str, port: int, stdout: str, stderr: str, returncode: int) -> Dict:
        """Parse the C scanner output to determine node capabilities"""
        result = {
            'ip': ip,
            'port': port,
            'raw_output': stdout,
            'returncode': returncode,
            'm3ua_supported': False,
            'asp_state': 'unknown',
            'vendor': 'unknown',
            'services': []
        }
        
        # Analyze output for success patterns
        if "ASP state changed" in stdout:
            result['m3ua_supported'] = True
            
            # Extract ASP state
            if "OSMO_SS7_ASP_STATE_ACTIVE" in stdout:
                result['asp_state'] = 'active'
                result['connection_quality'] = 0.9
            elif "OSMO_SS7_ASP_STATE_INACTIVE" in stdout:
                result['asp_state'] = 'inactive' 
                result['connection_quality'] = 0.6
            elif "OSMO_SS7_ASP_STATE_DOWN" in stdout:
                result['asp_state'] = 'down'
                result['connection_quality'] = 0.3
                
            # Look for vendor signatures in the output
            if "Ericsson" in stdout:
                result['vendor'] = 'Ericsson'
            elif "Huawei" in stdout:
                result['vendor'] = 'Huawei'
            elif "Nokia" in stdout:
                result['vendor'] = 'Nokia'
                
            # Check for service discovery
            if "MAP service" in stdout:
                result['services'].append('MAP')
            if "CAP service" in stdout:
                result['services'].append('CAP')
            if "ISUP service" in stdout:
                result['services'].append('ISUP')
                
        elif "Failed" in stdout or "ERROR" in stdout:
            result['error'] = 'M3UA protocol error'
            result['m3ua_supported'] = False
            
        return result
    
    async def batch_scan(self, targets: List[tuple], max_concurrent: int = 5) -> List[Dict]:
        """Perform batch scanning of multiple targets"""
        semaphore = asyncio.Semaphore(max_concurrent)
        
        async def scan_with_semaphore(target):
            async with semaphore:
                return await self.scan_single_target(target[0], target[1])
        
        tasks = [scan_with_semaphore(target) for target in targets]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        # Filter out exceptions
        valid_results = []
        for result in results:
            if isinstance(result, Exception):
                self.logger.error(f"Scan task failed: {result}")
            else:
                valid_results.append(result)
                
        return valid_results

# Integration with your interactive scanner
class InteractiveRealScanner:
    def __init__(self):
        self.real_scanner = RealM3UAScanner()
        self.discovered_nodes = []
        
    async def real_network_discovery(self, target_range: str) -> List[Dict]:
        """Replace simulated discovery with real scanning"""
        print("🚀 Starting REAL M3UA network discovery with libosmo-sigtran...")
        
        # Generate target list from range (you'd implement this based on your needs)
        targets = self.generate_targets_from_range(target_range)
        
        print(f"🔍 Scanning {len(targets)} potential nodes...")
        
        # Perform real scanning
        results = await self.real_scanner.batch_scan(targets)
        
        # Filter successful discoveries
        discovered_nodes = [node for node in results if node.get('m3ua_supported', False)]
        
        print(f"✅ Real discovery completed: {len(discovered_nodes)} M3UA nodes found")
        return discovered_nodes
    
    def generate_targets_from_range(self, target_range: str) -> List[tuple]:
        """Generate IP:port combinations from target range"""
        # This is a simplified version - you'd implement proper IP range parsing
        targets = []
        
        # Example: for demonstration, scan common ports on a single IP
        common_ports = [2905, 2904, 2906, 2907]
        
        # If it's a single IP
        if '/' not in target_range:
            for port in common_ports:
                targets.append((target_range, port))
        else:
            # Implement IP range parsing here
            print(f"[INFO] Would scan IP range: {target_range}")
            # For now, return empty - you'd implement proper range scanning
            pass
            
        return targets

# Usage example
async def main():
    # Check if the C scanner is compiled
    if not os.path.exists("./real_m3ua_scanner"):
        print("❌ Please compile the C scanner first: make")
        return
    
    scanner = InteractiveRealScanner()
    
    # Real scanning
    target = "10.0.1.100"  # Your target
    nodes = await scanner.real_network_discovery(target)
    
    # Present results
    print("\n🎯 REAL DISCOVERY RESULTS:")
    print("=" * 60)
    for node in nodes:
        print(f"IP: {node['ip']}:{node['port']}")
        print(f"  Vendor: {node.get('vendor', 'unknown')}")
        print(f"  ASP State: {node.get('asp_state', 'unknown')}")
        print(f"  Services: {', '.join(node.get('services', []))}")
        print(f"  Quality: {node.get('connection_quality', 0):.1%}")
        print()

if __name__ == "__main__":
    asyncio.run(main())

