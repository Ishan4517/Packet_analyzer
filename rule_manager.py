"""
Rule management for blocking and filtering
"""
from dpi_types import AppType, FiveTuple
from typing import Set, List, Optional
import json
import threading
import logging

logger = logging.getLogger(__name__)


class RuleManager:
    """Manage blocking rules for IPs and applications"""
    
    def __init__(self):
        self.blocked_ips: Set[str] = set()
        self.blocked_apps: Set[AppType] = set()
        self.lock = threading.RLock()
    
    def block_ip(self, ip: str):
        """Block an IP address"""
        with self.lock:
            self.blocked_ips.add(ip)
            logger.info(f"Blocked IP: {ip}")
    
    def unblock_ip(self, ip: str):
        """Unblock an IP address"""
        with self.lock:
            self.blocked_ips.discard(ip)
            logger.info(f"Unblocked IP: {ip}")
    
    def is_ip_blocked(self, ip: str) -> bool:
        """Check if an IP is blocked"""
        with self.lock:
            return ip in self.blocked_ips
    
    def block_app(self, app: AppType):
        """Block an application"""
        with self.lock:
            self.blocked_apps.add(app)
            logger.info(f"Blocked application: {app.name}")
    
    def unblock_app(self, app: AppType):
        """Unblock an application"""
        with self.lock:
            self.blocked_apps.discard(app)
            logger.info(f"Unblocked application: {app.name}")
    
    def block_app_by_name(self, app_name: str):
        """Block an application by name"""
        try:
            app = AppType[app_name.upper()]
            self.block_app(app)
        except KeyError:
            logger.warning(f"Unknown application: {app_name}")
    
    def is_app_blocked(self, app: AppType) -> bool:
        """Check if an application is blocked"""
        with self.lock:
            return app in self.blocked_apps
    
    def should_block_packet(self, src_ip: str, dst_ip: str, app: AppType) -> bool:
        """Check if a packet should be blocked based on rules"""
        with self.lock:
            # Block if destination or source IP is blocked
            if self.is_ip_blocked(dst_ip) or self.is_ip_blocked(src_ip):
                return True
            
            # Block if application is blocked
            if self.is_app_blocked(app):
                return True
            
            return False
    
    def load_rules(self, filename: str) -> bool:
        """Load rules from a JSON file"""
        try:
            with open(filename, 'r') as f:
                data = json.load(f)
            
            with self.lock:
                # Load blocked IPs
                if 'blocked_ips' in data:
                    self.blocked_ips = set(data['blocked_ips'])
                
                # Load blocked apps
                if 'blocked_apps' in data:
                    self.blocked_apps = set()
                    for app_name in data['blocked_apps']:
                        try:
                            app = AppType[app_name.upper()]
                            self.blocked_apps.add(app)
                        except KeyError:
                            logger.warning(f"Unknown application in rules: {app_name}")
            
            logger.info(f"Loaded {len(self.blocked_ips)} IP rules and {len(self.blocked_apps)} app rules from {filename}")
            return True
        except Exception as e:
            logger.error(f"Error loading rules from {filename}: {e}")
            return False
    
    def save_rules(self, filename: str) -> bool:
        """Save rules to a JSON file"""
        try:
            with self.lock:
                data = {
                    'blocked_ips': list(self.blocked_ips),
                    'blocked_apps': [app.name for app in self.blocked_apps],
                }
            
            with open(filename, 'w') as f:
                json.dump(data, f, indent=2)
            
            logger.info(f"Saved rules to {filename}")
            return True
        except Exception as e:
            logger.error(f"Error saving rules to {filename}: {e}")
            return False
    
    def get_blocked_ips(self) -> List[str]:
        """Get list of blocked IPs"""
        with self.lock:
            return list(self.blocked_ips)
    
    def get_blocked_apps(self) -> List[str]:
        """Get list of blocked apps"""
        with self.lock:
            return [app.name for app in self.blocked_apps]
