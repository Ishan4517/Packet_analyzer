#!/usr/bin/env python3
"""
QUICK START GUIDE - DPI Engine Python Version

This script demonstrates the basic usage of the DPI Engine.
"""

import sys
import logging
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def print_banner():
    """Print welcome banner"""
    print("\n" + "="*70)
    print("DPI ENGINE - Python Version Quick Start")
    print("="*70 + "\n")


def check_dependencies():
    """Check if all dependencies are installed"""
    logger.info("Checking dependencies...")
    
    try:
        import scapy
        logger.info("✓ Scapy is installed")
        return True
    except ImportError:
        logger.error("✗ Scapy is not installed")
        logger.error("  Install with: pip install -r requirements.txt")
        return False


def example_1_packet_analysis():
    """Example 1: Analyze packets in a PCAP file"""
    print("\n" + "-"*70)
    print("Example 1: Simple Packet Analysis")
    print("-"*70)
    print("""
Uses: main.py

The main.py script reads a PCAP file and displays detailed information
about each packet (Ethernet, IP, TCP/UDP headers, payload preview).

Usage:
    python main.py <pcap_file> [max_packets]

Example:
    python main.py test_dpi.pcap
    python main.py capture.pcap 10  # Show first 10 packets

Output:
    - MAC addresses
    - IP addresses
    - TCP/UDP ports
    - TCP flags
    - Payload preview (hex dump)
    """)


def example_2_dpi_filtering():
    """Example 2: DPI Engine with filtering"""
    print("\n" + "-"*70)
    print("Example 2: DPI Engine with Packet Filtering")
    print("-"*70)
    print("""
Uses: dpi_main.py

The dpi_main.py script processes a PCAP file through the DPI engine,
filtering packets based on IP addresses and application types.

Usage:
    python dpi_main.py <input.pcap> <output.pcap> [options]

Options:
    --rules <file>      Load blocking rules from JSON
    --block-ip <ip>     Block a specific IP address
    --block-app <app>   Block a specific application (YOUTUBE, NETFLIX, etc)
    --lbs <n>           Number of load balancers (default: 2)
    --fps <n>           Fast paths per load balancer (default: 2)
    --verbose           Enable verbose logging

Examples:
    # Basic filtering
    python dpi_main.py input.pcap output.pcap
    
    # Block YouTube
    python dpi_main.py input.pcap output.pcap --block-app YOUTUBE
    
    # Block an IP address
    python dpi_main.py input.pcap output.pcap --block-ip 192.168.1.100
    
    # Use rules file
    python dpi_main.py input.pcap output.pcap --rules example_rules.json
    
    # Verbose output
    python dpi_main.py input.pcap output.pcap --verbose

Output:
    - input.pcap: Original traffic
    - output.pcap: Filtered traffic (blocked packets removed)
    """)


def example_3_multithreaded():
    """Example 3: Multi-threaded DPI Engine"""
    print("\n" + "-"*70)
    print("Example 3: Multi-threaded DPI Engine")
    print("-"*70)
    print("""
Uses: dpi_main_mt.py

The dpi_main_mt.py script uses multiple threads to process packets,
mimicking the architecture of the original C++ version.

Architecture:
    - Load Balancers: Distribute packets to Fast Paths
    - Fast Paths: Classify and filter packets in parallel
    
Usage:
    python dpi_main_mt.py <input.pcap> <output.pcap> [options]

Options:
    --lbs <n>       Number of load balancer threads (default: 2)
    --fps <n>       Fast path threads per LB (default: 2)
    --rules <file>  Load blocking rules from JSON
    --verbose       Enable verbose logging

Examples:
    # 2 LBs with 2 FPs each (default)
    python dpi_main_mt.py input.pcap output.pcap
    
    # 4 LBs with 4 FPs each
    python dpi_main_mt.py input.pcap output.pcap --lbs 4 --fps 4
    
    # With rules
    python dpi_main_mt.py input.pcap output.pcap --rules example_rules.json

Output:
    - Thread names in logs (LB-0, FP-0, FP-1, etc)
    - Statistics for each thread
    - Total packets processed, passed, and blocked
    """)


def example_4_custom_rules():
    """Example 4: Creating custom rules"""
    print("\n" + "-"*70)
    print("Example 4: Custom Blocking Rules")
    print("-"*70)
    print("""
Rules files are JSON format with two sections:

1. blocked_ips: IP addresses to block
2. blocked_apps: Application types to block

Supported applications:
    HTTP, HTTPS, DNS, TLS, QUIC
    GOOGLE, FACEBOOK, YOUTUBE, TWITTER, INSTAGRAM
    NETFLIX, AMAZON, MICROSOFT, APPLE
    WHATSAPP, TELEGRAM, TIKTOK, SPOTIFY
    ZOOM, DISCORD, GITHUB, CLOUDFLARE

Example rules.json file:

    {
      "blocked_ips": [
        "192.168.1.100",
        "10.0.0.50",
        "172.16.0.1"
      ],
      "blocked_apps": [
        "YOUTUBE",
        "FACEBOOK",
        "NETFLIX",
        "TIKTOK"
      ]
    }

Usage:
    python dpi_main.py input.pcap output.pcap --rules rules.json

How it works:
    1. Reads rules.json
    2. Blocks any packet with blocked IP
    3. Blocks any packet with blocked app (via SNI/Host headers)
    4. Writes unblocked packets to output.pcap
    """)


def example_5_integration():
    """Example 5: Integration with Wireshark"""
    print("\n" + "-"*70)
    print("Example 5: Integration with Wireshark")
    print("-"*70)
    print("""
Workflow:
    1. Capture traffic with Wireshark
    2. Filter with DPI Engine
    3. Analyze filtered traffic

Steps:
    # 1. Capture traffic (in Wireshark GUI or from command line)
    tcpdump -i eth0 -w original.pcap
    
    # 2. Create rules
    cat > rules.json << 'EOF'
    {
      "blocked_apps": ["YOUTUBE", "FACEBOOK"]
    }
    EOF
    
    # 3. Filter with DPI Engine
    python dpi_main.py original.pcap filtered.pcap --rules rules.json
    
    # 4. Open filtered.pcap in Wireshark
    wireshark filtered.pcap
    
    # 5. Analyze results
    - Compare original.pcap vs filtered.pcap
    - Check packet counts
    - Verify blocked applications were removed
    """)


def example_6_testing():
    """Example 6: Testing and verification"""
    print("\n" + "-"*70)
    print("Example 6: Testing and Verification")
    print("-"*70)
    print("""
Run installation test:
    python test_installation.py
    
This tests:
    - All modules can be imported
    - Core data structures work
    - SNI extraction functions
    - Rule manager functions
    
If all tests pass, the DPI Engine is ready to use.

Test with sample PCAP:
    python main.py test_dpi.pcap
    
This shows detailed packet information from the included test file.
    """)


def main():
    """Main function"""
    print_banner()
    
    if not check_dependencies():
        logger.error("\nPlease install dependencies first:")
        logger.error("  pip install -r requirements.txt")
        return 1
    
    logger.info("✓ All dependencies available\n")
    
    # Print all examples
    example_1_packet_analysis()
    example_2_dpi_filtering()
    example_3_multithreaded()
    example_4_custom_rules()
    example_5_integration()
    example_6_testing()
    
    # Print summary
    print("\n" + "="*70)
    print("QUICK START SUMMARY")
    print("="*70 + """

Step 1: Install Dependencies
    pip install -r requirements.txt

Step 2: Verify Installation
    python test_installation.py

Step 3: Try Simple Analysis
    python main.py test_dpi.pcap

Step 4: Run DPI Engine
    python dpi_main.py input.pcap output.pcap --block-app YOUTUBE

Step 5: (Optional) Use Multi-threaded Version
    python dpi_main_mt.py input.pcap output.pcap --lbs 2 --fps 2

Documentation:
    - See README_PYTHON.md for comprehensive documentation
    - See example_rules.json for rule file format
    
Questions or Issues?
    - Review the code comments
    - Check the logging output (--verbose flag)
    - Examine the Scapy documentation for packet details
    
""")
    
    return 0


if __name__ == "__main__":
    sys.exit(main())
