"""
Main DPI Engine - orchestrates packet processing
"""
from pcap_io import PcapReader, PcapWriter
from packet_parser import PacketParser
from sni_extractor import SNIExtractor, HTTPHostExtractor
from connection_tracker import ConnectionTracker, GlobalConnectionTable
from rule_manager import RuleManager
from dpi_types import FiveTuple, AppType, ConnectionState, ParsedPacket, Protocol
from scapy.all import Packet, IP, TCP, UDP, Raw
from typing import Optional, Dict, List
import threading
import queue
import logging
from dataclasses import dataclass
import time

logger = logging.getLogger(__name__)


@dataclass
class PacketJob:
    """Packet job for processing"""
    packet: Packet
    packet_num: int
    parsed: Optional[ParsedPacket] = None


class DPIEngine:
    """Deep Packet Inspection Engine"""
    
    class Config:
        """Engine configuration"""
        def __init__(self):
            self.num_load_balancers = 2
            self.fps_per_lb = 2
            self.queue_size = 10000
            self.rules_file = None
            self.verbose = False
    
    def __init__(self, config: Config = None):
        if config is None:
            config = DPIEngine.Config()
        
        self.config = config
        self.rule_manager = None
        self.connection_table = None
        self.running = False
        self.processing_complete = False
        
        # Output queue and writer
        self.output_queue = queue.Queue(maxsize=config.queue_size)
        self.output_writer = None
        self.output_file = None
        self.output_packets: List[Packet] = []
        
        # Threading
        self.output_thread = None
        self.reader_packets: List[Packet] = []
        
        logger.info(f"DPI Engine initialized with {config.num_load_balancers} LBs and {config.fps_per_lb} FPs per LB")
    
    def initialize(self) -> bool:
        """Initialize the engine"""
        try:
            # Create rule manager
            self.rule_manager = RuleManager()
            
            # Load rules if specified
            if self.config.rules_file:
                if not self.rule_manager.load_rules(self.config.rules_file):
                    logger.warning(f"Could not load rules from {self.config.rules_file}")
            
            # Create connection table
            self.connection_table = GlobalConnectionTable(
                num_fps=self.config.num_load_balancers * self.config.fps_per_lb
            )
            
            logger.info("DPI Engine initialized successfully")
            return True
        except Exception as e:
            logger.error(f"Error initializing DPI Engine: {e}")
            return False
    
    def process_file(self, input_file: str, output_file: str) -> bool:
        """Process a PCAP file"""
        try:
            logger.info(f"Processing: {input_file}")
            logger.info(f"Output to:  {output_file}")
            
            # Initialize if not already done
            if self.rule_manager is None:
                if not self.initialize():
                    return False
            
            # Read input packets
            reader = PcapReader(input_file)
            if not reader.open():
                return False
            
            # Process packets
            packet_num = 0
            while True:
                pkt = reader.read_next_packet()
                if pkt is None:
                    break
                
                packet_num += 1
                self.process_packet(pkt, packet_num)
            
            logger.info(f"Processed {packet_num} packets")
            
            # Write output packets
            writer = PcapWriter(output_file)
            writer.write_packets(self.output_packets)
            writer.close()
            
            # Print statistics
            if self.connection_table:
                stats = self.connection_table.get_global_stats()
                logger.info(f"\nStats: {stats}")
            
            return True
        except Exception as e:
            logger.error(f"Error processing file: {e}")
            return False
    
    def process_packet(self, packet: Packet, packet_num: int):
        """Process a single packet"""
        try:
            # Parse packet
            parsed = PacketParser.parse(packet)
            if not parsed:
                return
            
            # Get flow tuple if available
            five_tuple = parsed.get_five_tuple()
            if not five_tuple:
                # Not an IP packet with TCP/UDP, just forward it
                self.output_packets.append(packet)
                return
            
            # Get or create connection entry
            tracker = ConnectionTracker()  # Simplified for now
            conn = tracker.get_or_create_connection(five_tuple)
            
            # Extract application info from payload
            if parsed.has_tcp and parsed.payload_length > 0:
                # Try TLS SNI extraction
                if parsed.dest_port == 443 or parsed.src_port == 443:
                    sni = SNIExtractor.extract(parsed.payload_data)
                    if sni:
                        app = self._classify_app_from_sni(sni)
                        tracker.classify_connection(conn, app, sni)
                
                # Try HTTP Host extraction
                elif parsed.dest_port == 80 or parsed.src_port == 80:
                    host = HTTPHostExtractor.extract(parsed.payload_data)
                    if host:
                        tracker.classify_connection(conn, AppType.HTTP, host)
            
            # Check if should block
            should_block = False
            if self.rule_manager:
                should_block = self.rule_manager.should_block_packet(
                    five_tuple.src_ip,
                    five_tuple.dst_ip,
                    conn.app_type
                )
            
            # Output or block
            if not should_block:
                self.output_packets.append(packet)
                conn.state = ConnectionState.ESTABLISHED
            else:
                tracker.block_connection(conn)
                conn.state = ConnectionState.BLOCKED
        
        except Exception as e:
            logger.debug(f"Error processing packet {packet_num}: {e}")
    
    def _classify_app_from_sni(self, sni: str) -> AppType:
        """Classify application based on SNI"""
        sni_lower = sni.lower()
        
        if 'google' in sni_lower or 'googleapis' in sni_lower:
            return AppType.GOOGLE
        elif 'youtube' in sni_lower:
            return AppType.YOUTUBE
        elif 'facebook' in sni_lower or 'fbcdn' in sni_lower:
            return AppType.FACEBOOK
        elif 'instagram' in sni_lower:
            return AppType.INSTAGRAM
        elif 'twitter' in sni_lower:
            return AppType.TWITTER
        elif 'netflix' in sni_lower:
            return AppType.NETFLIX
        elif 'amazon' in sni_lower or 'aws' in sni_lower:
            return AppType.AMAZON
        elif 'microsoft' in sni_lower or 'office' in sni_lower:
            return AppType.MICROSOFT
        elif 'apple' in sni_lower:
            return AppType.APPLE
        elif 'whatsapp' in sni_lower:
            return AppType.WHATSAPP
        elif 'telegram' in sni_lower:
            return AppType.TELEGRAM
        elif 'tiktok' in sni_lower:
            return AppType.TIKTOK
        elif 'spotify' in sni_lower:
            return AppType.SPOTIFY
        elif 'zoom' in sni_lower:
            return AppType.ZOOM
        elif 'discord' in sni_lower:
            return AppType.DISCORD
        elif 'github' in sni_lower:
            return AppType.GITHUB
        elif 'cloudflare' in sni_lower:
            return AppType.CLOUDFLARE
        
        return AppType.HTTPS
    
    def block_ip(self, ip: str):
        """Block an IP address"""
        if self.rule_manager:
            self.rule_manager.block_ip(ip)
    
    def unblock_ip(self, ip: str):
        """Unblock an IP address"""
        if self.rule_manager:
            self.rule_manager.unblock_ip(ip)
    
    def block_app(self, app: AppType):
        """Block an application"""
        if self.rule_manager:
            self.rule_manager.block_app(app)
    
    def unblock_app(self, app: AppType):
        """Unblock an application"""
        if self.rule_manager:
            self.rule_manager.unblock_app(app)
    
    def block_app_by_name(self, app_name: str):
        """Block an application by name"""
        if self.rule_manager:
            self.rule_manager.block_app_by_name(app_name)
