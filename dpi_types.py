"""
Data structures and enums for DPI Engine
"""
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Optional, Tuple
import hashlib


class AppType(Enum):
    """Application type classification"""
    UNKNOWN = 0
    HTTP = 1
    HTTPS = 2
    DNS = 3
    TLS = 4
    QUIC = 5
    
    # Specific applications (detected via SNI)
    GOOGLE = 10
    FACEBOOK = 11
    YOUTUBE = 12
    TWITTER = 13
    INSTAGRAM = 14
    NETFLIX = 15
    AMAZON = 16
    MICROSOFT = 17
    APPLE = 18
    WHATSAPP = 19
    TELEGRAM = 20
    TIKTOK = 21
    SPOTIFY = 22
    ZOOM = 23
    DISCORD = 24
    GITHUB = 25
    CLOUDFLARE = 26


class ConnectionState(Enum):
    """State of a connection/flow"""
    NEW = auto()
    ESTABLISHED = auto()
    CLASSIFIED = auto()
    BLOCKED = auto()
    CLOSED = auto()


@dataclass
class FiveTuple:
    """Uniquely identifies a connection/flow"""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int  # TCP=6, UDP=17
    
    def __eq__(self, other):
        if not isinstance(other, FiveTuple):
            return False
        return (self.src_ip == other.src_ip and
                self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and
                self.dst_port == other.dst_port and
                self.protocol == other.protocol)
    
    def __hash__(self):
        # Combine all fields for hash
        value = f"{self.src_ip}:{self.dst_ip}:{self.src_port}:{self.dst_port}:{self.protocol}"
        return int(hashlib.md5(value.encode()).hexdigest(), 16)
    
    def reverse(self) -> "FiveTuple":
        """Create reverse tuple (for matching bidirectional flows)"""
        return FiveTuple(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol
        )
    
    def __str__(self):
        proto = "TCP" if self.protocol == 6 else "UDP" if self.protocol == 17 else str(self.protocol)
        return f"{self.src_ip}:{self.src_port} -> {self.dst_ip}:{self.dst_port} ({proto})"


@dataclass
class ParsedPacket:
    """Parsed packet information - human-readable format"""
    # Timestamps
    timestamp_sec: int = 0
    timestamp_usec: int = 0
    
    # Ethernet layer
    src_mac: str = ""
    dest_mac: str = ""
    ether_type: int = 0
    
    # IP layer
    has_ip: bool = False
    ip_version: int = 4
    src_ip: str = ""
    dest_ip: str = ""
    protocol: int = 0
    ttl: int = 0
    
    # Transport layer
    has_tcp: bool = False
    has_udp: bool = False
    src_port: int = 0
    dest_port: int = 0
    
    # TCP-specific
    tcp_flags: int = 0
    seq_number: int = 0
    ack_number: int = 0
    
    # Payload
    payload_length: int = 0
    payload_data: Optional[bytes] = None
    
    def get_five_tuple(self) -> Optional[FiveTuple]:
        """Get the five-tuple from this packet"""
        if self.has_ip and (self.has_tcp or self.has_udp):
            return FiveTuple(
                src_ip=self.src_ip,
                dst_ip=self.dest_ip,
                src_port=self.src_port,
                dest_port=self.dest_port,
                protocol=self.protocol
            )
        return None


@dataclass
class Connection:
    """Represents an active connection/flow"""
    five_tuple: FiveTuple
    state: ConnectionState = ConnectionState.NEW
    
    # Classification
    app_type: AppType = AppType.UNKNOWN
    sni: Optional[str] = None
    
    # Statistics
    packets_seen: int = 0
    bytes_sent: int = 0
    bytes_received: int = 0
    
    # Timestamps
    created_at: float = field(default_factory=lambda: __import__('time').time())
    last_seen: float = field(default_factory=lambda: __import__('time').time())
    
    def update_seen(self):
        """Update last_seen timestamp"""
        import time
        self.last_seen = time.time()


def app_type_to_string(app: AppType) -> str:
    """Convert AppType enum to string"""
    return app.name


def sni_to_app_type(sni: str) -> AppType:
    """Classify application from SNI"""
    sni_lower = sni.lower()
    
    # Domain patterns -> AppType
    patterns = {
        'google': AppType.GOOGLE,
        'youtube': AppType.YOUTUBE,
        'facebook': AppType.FACEBOOK,
        'instagram': AppType.INSTAGRAM,
        'twitter': AppType.TWITTER,
        'netflix': AppType.NETFLIX,
        'amazon': AppType.AMAZON,
        'microsoft': AppType.MICROSOFT,
        'apple': AppType.APPLE,
        'whatsapp': AppType.WHATSAPP,
        'telegram': AppType.TELEGRAM,
        'tiktok': AppType.TIKTOK,
        'spotify': AppType.SPOTIFY,
        'zoom': AppType.ZOOM,
        'discord': AppType.DISCORD,
        'github': AppType.GITHUB,
        'cloudflare': AppType.CLOUDFLARE,
    }
    
    for pattern, app in patterns.items():
        if pattern in sni_lower:
            return app
    
    return AppType.HTTPS


# Protocol numbers
class Protocol:
    ICMP = 1
    TCP = 6
    UDP = 17


# EtherType values
class EtherType:
    IPv4 = 0x0800
    IPv6 = 0x86DD
    ARP = 0x0806


# TCP Flags
class TCPFlags:
    FIN = 0x01
    SYN = 0x02
    RST = 0x04
    PSH = 0x08
    ACK = 0x10
    URG = 0x20
