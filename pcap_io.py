"""
PCAP file reading and writing
"""
from typing import Optional, List
from scapy.all import rdpcap, wrpcap, Packet
import struct
import logging

logger = logging.getLogger(__name__)


class PcapReader:
    """Read PCAP files using Scapy"""
    
    def __init__(self, filename: str):
        self.filename = filename
        self.packets: List[Packet] = []
        self.current_index = 0
    
    def open(self) -> bool:
        """Open and read a PCAP file"""
        try:
            self.packets = rdpcap(self.filename)
            logger.info(f"Opened PCAP file: {self.filename}")
            logger.info(f"  Total packets: {len(self.packets)}")
            return True
        except Exception as e:
            logger.error(f"Error opening PCAP file: {e}")
            return False
    
    def read_next_packet(self) -> Optional[Packet]:
        """Read the next packet from the file"""
        if self.current_index < len(self.packets):
            packet = self.packets[self.current_index]
            self.current_index += 1
            return packet
        return None
    
    def reset(self):
        """Reset to the beginning"""
        self.current_index = 0
    
    def is_open(self) -> bool:
        """Check if file is open"""
        return len(self.packets) > 0
    
    def get_packet_count(self) -> int:
        """Get total number of packets"""
        return len(self.packets)


class PcapWriter:
    """Write PCAP files using Scapy"""
    
    def __init__(self, filename: str):
        self.filename = filename
        self.packets: List[Packet] = []
    
    def write_packet(self, packet: Packet):
        """Add a packet to be written"""
        self.packets.append(packet)
    
    def write_packets(self, packets: List[Packet]):
        """Add multiple packets to be written"""
        self.packets.extend(packets)
    
    def close(self):
        """Write all packets to file and close"""
        if self.packets:
            try:
                wrpcap(self.filename, self.packets)
                logger.info(f"Wrote {len(self.packets)} packets to {self.filename}")
                return True
            except Exception as e:
                logger.error(f"Error writing PCAP file: {e}")
                return False
        return True
    
    def __enter__(self):
        return self
    
    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
