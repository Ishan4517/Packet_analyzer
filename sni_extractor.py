"""
SNI extraction from TLS ClientHello packets
"""
from typing import Optional, List, Tuple
import struct
import logging

logger = logging.getLogger(__name__)


class SNIExtractor:
    """Extract Server Name Indication from TLS Client Hello"""
    
    # TLS Constants
    CONTENT_TYPE_HANDSHAKE = 0x16
    HANDSHAKE_CLIENT_HELLO = 0x01
    EXTENSION_SNI = 0x0000
    SNI_TYPE_HOSTNAME = 0x00
    
    @staticmethod
    def extract(payload: bytes) -> Optional[str]:
        """
        Extract SNI from TLS Client Hello packet
        payload should point to the start of TCP payload (after TCP header)
        """
        if not payload or len(payload) < 43:
            return None
        
        # Check if this is a TLS Handshake record
        if payload[0] != SNIExtractor.CONTENT_TYPE_HANDSHAKE:
            return None
        
        # Check TLS version (bytes 1-2)
        # Skip to handshake type (byte 5)
        if len(payload) < 6:
            return None
        
        if payload[5] != SNIExtractor.HANDSHAKE_CLIENT_HELLO:
            return None
        
        # Get handshake length (bytes 6-8, big-endian 24-bit)
        if len(payload) < 9:
            return None
        
        # Skip client version (2 bytes), random (32 bytes), session ID...
        offset = 9 + 2 + 32  # After ClientVersion and Random
        
        if len(payload) <= offset:
            return None
        
        # Session ID length
        session_id_len = payload[offset]
        offset += 1 + session_id_len
        
        # Cipher suites length (2 bytes, big-endian)
        if len(payload) < offset + 2:
            return None
        
        cipher_len = struct.unpack("!H", payload[offset:offset+2])[0]
        offset += 2 + cipher_len
        
        # Compression methods length
        if len(payload) <= offset:
            return None
        
        compression_len = payload[offset]
        offset += 1 + compression_len
        
        # Extensions length (2 bytes, big-endian)
        if len(payload) < offset + 2:
            return None
        
        extensions_len = struct.unpack("!H", payload[offset:offset+2])[0]
        offset += 2
        
        # Parse extensions
        ext_end = offset + extensions_len
        
        while offset < ext_end and offset + 4 <= len(payload):
            # Extension type (2 bytes, big-endian)
            ext_type = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            
            # Extension length (2 bytes, big-endian)
            ext_len = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            
            # Check if this is SNI extension
            if ext_type == SNIExtractor.EXTENSION_SNI:
                # SNI list length (2 bytes, big-endian)
                if offset + 2 > len(payload):
                    return None
                
                sni_list_len = struct.unpack("!H", payload[offset:offset+2])[0]
                offset += 2
                
                # SNI entry
                if offset + 3 > len(payload):
                    return None
                
                sni_type = payload[offset]
                offset += 1
                
                if sni_type != SNIExtractor.SNI_TYPE_HOSTNAME:
                    return None
                
                # Hostname length (2 bytes, big-endian)
                hostname_len = struct.unpack("!H", payload[offset:offset+2])[0]
                offset += 2
                
                if offset + hostname_len > len(payload):
                    return None
                
                # Hostname
                hostname = payload[offset:offset+hostname_len].decode('utf-8', errors='ignore')
                return hostname
            
            offset += ext_len
        
        return None
    
    @staticmethod
    def is_tls_client_hello(payload: bytes) -> bool:
        """Check if this looks like a TLS Client Hello"""
        if not payload or len(payload) < 6:
            return False
        return payload[0] == SNIExtractor.CONTENT_TYPE_HANDSHAKE and payload[5] == SNIExtractor.HANDSHAKE_CLIENT_HELLO
    
    @staticmethod
    def extract_extensions(payload: bytes) -> List[Tuple[int, str]]:
        """Extract all extensions from TLS ClientHello (for debugging)"""
        extensions = []
        
        if not SNIExtractor.is_tls_client_hello(payload):
            return extensions
        
        offset = 9 + 2 + 32
        
        if len(payload) <= offset:
            return extensions
        
        session_id_len = payload[offset]
        offset += 1 + session_id_len
        
        if len(payload) < offset + 2:
            return extensions
        
        cipher_len = struct.unpack("!H", payload[offset:offset+2])[0]
        offset += 2 + cipher_len
        
        if len(payload) <= offset:
            return extensions
        
        compression_len = payload[offset]
        offset += 1 + compression_len
        
        if len(payload) < offset + 2:
            return extensions
        
        extensions_len = struct.unpack("!H", payload[offset:offset+2])[0]
        offset += 2
        
        ext_end = offset + extensions_len
        
        while offset < ext_end and offset + 4 <= len(payload):
            ext_type = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            
            ext_len = struct.unpack("!H", payload[offset:offset+2])[0]
            offset += 2
            
            ext_name = f"Extension({ext_type})"
            if ext_type == SNIExtractor.EXTENSION_SNI:
                ext_name = "SNI"
            
            extensions.append((ext_type, ext_name))
            offset += ext_len
        
        return extensions


class HTTPHostExtractor:
    """Extract Host header from HTTP requests"""
    
    @staticmethod
    def extract(payload: bytes) -> Optional[str]:
        """Extract Host header from HTTP request"""
        if not payload or len(payload) < 10:
            return None
        
        # Check if payload starts with HTTP method
        payload_str = payload.decode('utf-8', errors='ignore')
        
        if not any(payload_str.startswith(method) for method in ['GET ', 'POST ', 'HEAD ', 'PUT ', 'DELETE ', 'OPTIONS ', 'TRACE ', 'CONNECT ']):
            return None
        
        # Find Host header
        lines = payload_str.split('\r\n')
        for line in lines:
            if line.lower().startswith('host:'):
                host = line[5:].strip()
                return host
        
        return None
    
    @staticmethod
    def is_http_request(payload: bytes) -> bool:
        """Check if this looks like an HTTP request"""
        if not payload or len(payload) < 10:
            return False
        
        payload_str = payload.decode('utf-8', errors='ignore')
        return any(payload_str.startswith(method) for method in ['GET ', 'POST ', 'HEAD ', 'PUT ', 'DELETE ', 'OPTIONS ', 'TRACE ', 'CONNECT '])
