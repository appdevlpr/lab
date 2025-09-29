#!/usr/bin/env python3
"""
Python wrapper for M3UA scanner - provides interactive control
"""

import asyncio
import subprocess
import json
import questionary
from typing import List, Dict, Optional
from dataclasses import dataclass
import logging

@dataclass
class M3UANode:
    ip: str
    port: int
    state: str
    m3ua_supported: bool
    vendor: str = "unknown"
    connection_quality: float = 0.0
    services: List[str] = None
    
    def __post_init__(self):
        if self.services is None:
            self.services = []

class M3UAScannerWrapper:
    def __init__(self, scanner_binary: str = "./m3ua-scanner"):
        self.scanner_binary = scanner_binary
        self.logger = logging.getLogger('m3ua_scanner')
        self.discovered_nodes: List[M3UANode] = []
        
    async def interactive_scan(self, target: str):
        """Perform interactive scanning with user decisions"""
        print(f"🔍 Starting interactive M3UA scan: {target}")
        
        # Run the C scanner in interactive mode
        process = await asyncio.create_subprocess_exec(
            self.scanner_binary, target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE
        )
        
        # Handle interactive communication
        await self._handle_interactive_session(process, target)
        
    async def _handle_interactive_session(self, process, target: str):
        """Handle the interactive session with the C scanner"""
        try:
            while process.returncode is None:
                # Read output from the scanner
                output = await process.stdout.readline()
                if output:
                    line = output.decode().strip()
                    print(line)
                    
                    # Detect discovery prompts and respond
                    if "Discovered M3UA Node" in line:
                        await self._handle_node_discovery(process)
                        
                # Check if process has exited
                await asyncio.sleep(0.1)
                
        except Exception as e:
            self.logger.error(f"Interactive session failed: {e}")
        finally:
            if process.returncode is None:
                process.terminate()
                
    async def _handle_node_discovery(self, process):
        """Handle node discovery interaction"""
        # Give user time to see the discovery message
        await asyncio.sleep(1)
        
        choice = await questionary.select(
            "What would you like to do with this node?",
            choices=[
                {"name": "✅ Connect to this node", "value": "connect"},
                {"name": "⏭️ Skip this node", "value": "skip"},
                {"name": "🔍 Scan deeper", "value": "deep_scan"},
                {"name": "🛑 Abort scanning", "value": "abort"}
            ]
        ).unsafe_ask_async()
        
        # Send response to the C scanner
        if choice == "connect":
            process.stdin.write(b"1\n")
        elif choice == "skip":
            process.stdin.write(b"2\n")
        elif choice == "deep_scan":
            process.stdin.write(b"3\n")
        elif choice == "abort":
            process.stdin.write(b"4\n")
            
        await process.stdin.drain()

async def main():
    """Main interactive scanner"""
    scanner = M3UAScannerWrapper()
    
    # Get target from user
    target = await questionary.text(
        "Enter target (IP or IP range):",
        default="10.0.1.100"
    ).unsafe_ask_async()
    
    # Start interactive scan
    await scanner.interactive_scan(target)

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(main())
