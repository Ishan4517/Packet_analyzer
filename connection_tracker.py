"""
Connection tracking and state management
"""
from dpi_types import FiveTuple, Connection, ConnectionState, AppType
from typing import Optional, Dict, List, Callable
import time
import threading
import logging

logger = logging.getLogger(__name__)


class ConnectionTracker:
    """Track active connections/flows"""
    
    def __init__(self, fp_id: int = 0, max_connections: int = 100000):
        self.fp_id = fp_id
        self.max_connections = max_connections
        
        # Connection table
        self.connections: Dict[FiveTuple, Connection] = {}
        
        # Statistics
        self.total_seen = 0
        self.classified_count = 0
        self.blocked_count = 0
        
        # Thread safety
        self.lock = threading.RLock()
    
    def get_or_create_connection(self, five_tuple: FiveTuple) -> Connection:
        """Get or create a connection entry"""
        with self.lock:
            if five_tuple not in self.connections:
                conn = Connection(five_tuple=five_tuple)
                self.connections[five_tuple] = conn
                self.total_seen += 1
            else:
                self.connections[five_tuple].update_seen()
            
            return self.connections[five_tuple]
    
    def get_connection(self, five_tuple: FiveTuple) -> Optional[Connection]:
        """Get existing connection (returns None if not found)"""
        with self.lock:
            return self.connections.get(five_tuple)
    
    def update_connection(self, conn: Connection, packet_size: int, is_outbound: bool):
        """Update connection with new packet"""
        with self.lock:
            conn.packets_seen += 1
            if is_outbound:
                conn.bytes_sent += packet_size
            else:
                conn.bytes_received += packet_size
            conn.update_seen()
    
    def classify_connection(self, conn: Connection, app: AppType, sni: Optional[str] = None):
        """Mark connection as classified"""
        with self.lock:
            if conn.state != ConnectionState.CLASSIFIED:
                conn.app_type = app
                conn.sni = sni
                conn.state = ConnectionState.CLASSIFIED
                self.classified_count += 1
                logger.debug(f"Classified {conn.five_tuple}: {app.name} (SNI: {sni})")
    
    def block_connection(self, conn: Connection):
        """Mark connection as blocked"""
        with self.lock:
            if conn.state != ConnectionState.BLOCKED:
                conn.state = ConnectionState.BLOCKED
                self.blocked_count += 1
                logger.debug(f"Blocked {conn.five_tuple}")
    
    def close_connection(self, five_tuple: FiveTuple):
        """Mark connection as closed"""
        with self.lock:
            if five_tuple in self.connections:
                self.connections[five_tuple].state = ConnectionState.CLOSED
    
    def cleanup_stale(self, timeout_seconds: int = 300) -> int:
        """Remove timed-out connections"""
        with self.lock:
            current_time = time.time()
            stale_tuples = []
            
            for five_tuple, conn in self.connections.items():
                if current_time - conn.last_seen > timeout_seconds:
                    stale_tuples.append(five_tuple)
            
            for five_tuple in stale_tuples:
                del self.connections[five_tuple]
            
            return len(stale_tuples)
    
    def get_all_connections(self) -> List[Connection]:
        """Get all connections"""
        with self.lock:
            return list(self.connections.values())
    
    def get_active_count(self) -> int:
        """Get active connection count"""
        with self.lock:
            return len(self.connections)
    
    def get_stats(self) -> dict:
        """Get statistics"""
        with self.lock:
            return {
                'active_connections': len(self.connections),
                'total_connections_seen': self.total_seen,
                'classified_connections': self.classified_count,
                'blocked_connections': self.blocked_count,
            }
    
    def clear(self):
        """Clear all connections"""
        with self.lock:
            self.connections.clear()
    
    def for_each(self, callback: Callable[[Connection], None]):
        """Iterate through all connections"""
        with self.lock:
            for conn in list(self.connections.values()):
                callback(conn)


class GlobalConnectionTable:
    """Aggregate statistics from all connection trackers"""
    
    def __init__(self, num_fps: int = 4):
        self.num_fps = num_fps
        self.trackers: Dict[int, ConnectionTracker] = {}
        self.lock = threading.Lock()
    
    def register_tracker(self, fp_id: int, tracker: ConnectionTracker):
        """Register a tracker for a fast path processor"""
        with self.lock:
            self.trackers[fp_id] = tracker
    
    def get_global_stats(self) -> dict:
        """Get aggregated statistics from all trackers"""
        with self.lock:
            total_active = 0
            total_seen = 0
            total_classified = 0
            total_blocked = 0
            
            for tracker in self.trackers.values():
                stats = tracker.get_stats()
                total_active += stats['active_connections']
                total_seen += stats['total_connections_seen']
                total_classified += stats['classified_connections']
                total_blocked += stats['blocked_connections']
            
            return {
                'total_active_connections': total_active,
                'total_connections_seen': total_seen,
                'total_classified_connections': total_classified,
                'total_blocked_connections': total_blocked,
                'num_fps': self.num_fps,
            }
    
    def cleanup_stale(self, timeout_seconds: int = 300) -> int:
        """Cleanup stale connections from all trackers"""
        with self.lock:
            total_removed = 0
            for tracker in self.trackers.values():
                total_removed += tracker.cleanup_stale(timeout_seconds)
            return total_removed
