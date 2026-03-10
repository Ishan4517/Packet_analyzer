"""
Packet parsing using Scapy
"""
from scapy.all import Packet, IP, TCP, UDP, Raw, Ether
from dpi_types import ParsedPacket, Protocol, EtherType, TCPFlags
from typing import Optional
import logging

logger = logging.getLogger(__name__)


class PacketParser:
    """Parse network packets using Scapy"""
    
    @staticmethod
    def parse(packet: Packet, timestamp_sec: int = 0, timestamp_usec: int = 0) -> Optional[ParsedPacket]:
        """Parse a Scapy packet into ParsedPacket"""
        parsed = ParsedPacket(timestamp_sec=timestamp_sec, timestamp_usec=timestamp_usec)
        
        # Ethernet layer
        if Ether in packet:
            ether = packet[Ether]
            parsed.src_mac = PacketParser.mac_to_string(ether.src)
            parsed.dest_mac = PacketParser.mac_to_string(ether.dst)
            parsed.ether_type = ether.type
        
        # IP layer
        if IP in packet:
            ip = packet[IP]
            parsed.has_ip = True
            parsed.ip_version = ip.version
            parsed.src_ip = ip.src
            parsed.dest_ip = ip.dst
            parsed.protocol = ip.proto
            parsed.ttl = ip.ttl
            
            # TCP layer
            if TCP in packet:
                tcp = packet[TCP]
                parsed.has_tcp = True
                parsed.src_port = tcp.sport
                parsed.dest_port = tcp.dport
                parsed.seq_number = tcp.seq
                parsed.ack_number = tcp.ack
                parsed.tcp_flags = tcp.flags
            
            # UDP layer
            elif UDP in packet:
                udp = packet[UDP]
                parsed.has_udp = True
                parsed.src_port = udp.sport
                parsed.dest_port = udp.dport
        
        # Payload
        if Raw in packet:
            raw = packet[Raw]
            payload = raw.load
            parsed.payload_data = payload
            parsed.payload_length = len(payload)
        
        return parsed
    
    @staticmethod
    def mac_to_string(mac: str) -> str:
        """Convert MAC address to string format"""
        return mac.lower() if isinstance(mac, str) else str(mac)
    
    @staticmethod
    def protocol_to_string(protocol: int) -> str:
        """Convert protocol number to string"""
        if protocol == Protocol.TCP:
            return "TCP"
        elif protocol == Protocol.UDP:
            return "UDP"
        elif protocol == Protocol.ICMP:
            return "ICMP"
        else:
            return f"Protocol({protocol})"
    
    @staticmethod
    def tcp_flags_to_string(flags: int) -> str:
        """Convert TCP flags to string"""
        flag_names = []
        if flags & TCPFlags.FIN:
            flag_names.append("FIN")
        if flags & TCPFlags.SYN:
            flag_names.append("SYN")
        if flags & TCPFlags.RST:
            flag_names.append("RST")
        if flags & TCPFlags.PSH:
            flag_names.append("PSH")
        if flags & TCPFlags.ACK:
            flag_names.append("ACK")
        if flags & TCPFlags.URG:
            flag_names.append("URG")
        
        return ",".join(flag_names) if flag_names else "NONE"
    
    @staticmethod
    def print_packet_summary(packet: Packet, packet_num: int, parsed: Optional[ParsedPacket] = None):
        """Print a human-readable summary of a packet"""
        if not parsed:
            parsed = PacketParser.parse(packet)
        
        if not parsed:
            logger.info(f"Packet #{packet_num}: Could not parse")
            return
        
        print(f"\n========== Packet #{packet_num} ==========")
        print(f"Time: {parsed.timestamp_sec}.{parsed.timestamp_usec:06d}")
        
        if parsed.has_ip:
            print(f"\n[IP{parsed.ip_version}]")
            print(f"  Source IP:      {parsed.src_ip}")
            print(f"  Destination IP: {parsed.dest_ip}")
            print(f"  Protocol:       {PacketParser.protocol_to_string(parsed.protocol)}")
            print(f"  TTL:            {parsed.ttl}")
        
        if parsed.has_tcp:
            print(f"\n[TCP]")
            print(f"  Source Port:      {parsed.src_port}")
            print(f"  Destination Port: {parsed.dest_port}")
            print(f"  Sequence Number:  {parsed.seq_number}")
            print(f"  Ack Number:       {parsed.ack_number}")
            print(f"  Flags:            {PacketParser.tcp_flags_to_string(parsed.tcp_flags)}")
        
        if parsed.has_udp:
            print(f"\n[UDP]")
            print(f"  Source Port:      {parsed.src_port}")
            print(f"  Destination Port: {parsed.dest_port}")
        
        if parsed.payload_length > 0:
            print(f"\n[Payload]")
            print(f"  Length: {parsed.payload_length} bytes")
            if parsed.payload_data:
                preview_len = min(parsed.payload_length, 32)
                preview = " ".join(f"{b:02x}" for b in parsed.payload_data[:preview_len])
                if parsed.payload_length > 32:
                    preview += " ..."
                print(f"  Preview: {preview}")
