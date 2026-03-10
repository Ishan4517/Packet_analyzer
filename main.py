#!/usr/bin/env python3
"""
Simple packet analyzer - reads a PCAP file and displays packet information
"""
import sys
import logging
from pcap_io import PcapReader
from packet_parser import PacketParser

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


def print_usage(program_name):
    """Print usage information"""
    print(f"Usage: {program_name} <pcap_file> [max_packets]")
    print("\nArguments:")
    print("  pcap_file   - Path to a .pcap file captured by Wireshark")
    print("  max_packets - (Optional) Maximum number of packets to display")
    print("\nExample:")
    print(f"  {program_name} capture.pcap")
    print(f"  {program_name} capture.pcap 10")


def main():
    """Main entry point"""
    print("====================================")
    print("   Python Packet Analyzer v1.0")
    print("====================================\n")
    
    # Parse arguments
    if len(sys.argv) < 2:
        print_usage(sys.argv[0])
        return 1
    
    filename = sys.argv[1]
    max_packets = None
    
    if len(sys.argv) > 2:
        try:
            max_packets = int(sys.argv[2])
        except ValueError:
            print(f"Error: max_packets must be an integer")
            return 1
    
    # Open and read PCAP file
    reader = PcapReader(filename)
    if not reader.open():
        return 1
    
    # Process packets
    packet_num = 0
    while True:
        packet = reader.read_next_packet()
        if packet is None:
            break
        
        packet_num += 1
        
        # Check max packets limit
        if max_packets and packet_num > max_packets:
            break
        
        # Parse and display packet
        parsed = PacketParser.parse(packet)
        if parsed:
            PacketParser.print_packet_summary(packet, packet_num, parsed)
    
    print(f"\n\nTotal packets: {packet_num}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
