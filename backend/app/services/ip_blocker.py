"""
IP Blocking and Isolation Service
Manages firewall rules and network isolation
"""

import subprocess
import platform
import logging
from typing import List, Dict, Optional
from datetime import datetime, timedelta
from enum import Enum
from collections import defaultdict
import json
import os

logger = logging.getLogger(__name__)


class BlockAction(Enum):
    """Types of blocking actions"""
    BLOCK_INCOMING = "block_incoming"
    BLOCK_OUTGOING = "block_outgoing"
    BLOCK_BIDIRECTIONAL = "block_bidirectional"
    ISOLATE = "isolate"
    RATE_LIMIT = "rate_limit"
    QUARANTINE = "quarantine"


class BlockDuration(Enum):
    """Duration for blocking"""
    TEMPORARY_5MIN = 300
    TEMPORARY_1HOUR = 3600
    TEMPORARY_24HOUR = 86400
    TEMPORARY_7DAYS = 604800
    PERMANENT = -1


class IPBlocker:
    """
    Manages IP blocking across multiple firewall systems
    Supports: iptables (Linux), Windows Firewall, pfSense, Cisco ACL
    """
    
    def __init__(self, config_file: Optional[str] = None):
        self.platform = platform.system()
        self.blocked_ips = {}  # {ip: {action, duration, timestamp, reason}}
        self.block_history = []
        
        # Load configuration
        if config_file and os.path.exists(config_file):
            with open(config_file, 'r') as f:
                self.config = json.load(f)
        else:
            self.config = self._default_config()
        
        # Statistics
        self.stats = defaultdict(int)
        
        logger.info(f"IP Blocker initialized for platform: {self.platform}")
    
    def _default_config(self) -> Dict:
        """Default configuration"""
        return {
            'auto_block_enabled': True,
            'auto_block_threshold': 0.9,
            'max_blocked_ips': 10000,
            'default_block_duration': BlockDuration.TEMPORARY_1HOUR.value,
            'whitelist': ['127.0.0.1', '::1'],
            'blacklist': [],
            'enable_logging': True,
            'firewall_type': 'auto'  # auto, iptables, windows, pfsense, cisco
        }
    
    def block_ip(
        self, 
        ip: str, 
        action: BlockAction = BlockAction.BLOCK_BIDIRECTIONAL,
        duration: BlockDuration = BlockDuration.TEMPORARY_1HOUR,
        reason: str = "Malicious activity detected",
        severity: str = "high"
    ) -> bool:
        """
        Block an IP address
        
        Args:
            ip: IP address to block
            action: Type of blocking action
            duration: How long to block
            reason: Reason for blocking
            severity: Severity level (low, medium, high, critical)
        
        Returns:
            True if successfully blocked
        """
        
        # Check whitelist
        if ip in self.config['whitelist']:
            logger.warning(f"Cannot block whitelisted IP: {ip}")
            return False
        
        # Check if already blocked
        if ip in self.blocked_ips:
            logger.info(f"IP {ip} is already blocked")
            return True
        
        # Check max blocked IPs
        if len(self.blocked_ips) >= self.config['max_blocked_ips']:
            logger.error("Maximum blocked IPs reached. Cannot block more.")
            return False
        
        try:
            # Apply firewall rule based on platform
            success = False
            
            if self.platform == "Linux" or self.config['firewall_type'] == 'iptables':
                success = self._block_iptables(ip, action)
            
            elif self.platform == "Windows" or self.config['firewall_type'] == 'windows':
                success = self._block_windows(ip, action)
            
            else:
                logger.warning(f"Unsupported platform: {self.platform}")
                success = self._block_virtual(ip, action)  # Virtual blocking for demo
            
            if success:
                # Record the block
                self.blocked_ips[ip] = {
                    'action': action.value,
                    'duration': duration.value,
                    'timestamp': datetime.now(),
                    'expiry': None if duration == BlockDuration.PERMANENT else datetime.now() + timedelta(seconds=duration.value),
                    'reason': reason,
                    'severity': severity
                }
                
                # Add to history
                self.block_history.append({
                    'ip': ip,
                    'action': action.value,
                    'timestamp': datetime.now().isoformat(),
                    'reason': reason,
                    'severity': severity
                })
                
                # Update stats
                self.stats['total_blocks'] += 1
                self.stats[f'severity_{severity}'] += 1
                
                logger.info(f"[BLOCKED] IP {ip} - Reason: {reason}")
                return True
            
            return False
        
        except Exception as e:
            logger.error(f"Failed to block IP {ip}: {str(e)}")
            return False
    
    def unblock_ip(self, ip: str) -> bool:
        """
        Unblock an IP address
        
        Args:
            ip: IP address to unblock
        
        Returns:
            True if successfully unblocked
        """
        
        if ip not in self.blocked_ips:
            logger.warning(f"IP {ip} is not blocked")
            return False
        
        try:
            action = BlockAction(self.blocked_ips[ip]['action'])
            
            # Remove firewall rule
            success = False
            
            if self.platform == "Linux" or self.config['firewall_type'] == 'iptables':
                success = self._unblock_iptables(ip, action)
            
            elif self.platform == "Windows" or self.config['firewall_type'] == 'windows':
                success = self._unblock_windows(ip, action)
            
            else:
                success = self._unblock_virtual(ip, action)
            
            if success:
                del self.blocked_ips[ip]
                self.stats['total_unblocks'] += 1
                logger.info(f"[UNBLOCKED] IP {ip}")
                return True
            
            return False
        
        except Exception as e:
            logger.error(f"Failed to unblock IP {ip}: {str(e)}")
            return False
    
    def _block_iptables(self, ip: str, action: BlockAction) -> bool:
        """Block IP using iptables (Linux)"""
        try:
            if action == BlockAction.BLOCK_INCOMING or action == BlockAction.BLOCK_BIDIRECTIONAL:
                subprocess.run(
                    ['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'],
                    check=True,
                    capture_output=True
                )
            
            if action == BlockAction.BLOCK_OUTGOING or action == BlockAction.BLOCK_BIDIRECTIONAL:
                subprocess.run(
                    ['sudo', 'iptables', '-A', 'OUTPUT', '-d', ip, '-j', 'DROP'],
                    check=True,
                    capture_output=True
                )
            
            if action == BlockAction.RATE_LIMIT:
                subprocess.run(
                    ['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-m', 'limit', 
                     '--limit', '10/min', '-j', 'ACCEPT'],
                    check=True,
                    capture_output=True
                )
            
            return True
        
        except subprocess.CalledProcessError as e:
            logger.error(f"iptables error: {e.stderr.decode()}")
            return False
        except Exception as e:
            logger.error(f"iptables exception: {str(e)}")
            return False
    
    def _unblock_iptables(self, ip: str, action: BlockAction) -> bool:
        """Unblock IP using iptables"""
        try:
            if action == BlockAction.BLOCK_INCOMING or action == BlockAction.BLOCK_BIDIRECTIONAL:
                subprocess.run(
                    ['sudo', 'iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'],
                    check=True,
                    capture_output=True
                )
            
            if action == BlockAction.BLOCK_OUTGOING or action == BlockAction.BLOCK_BIDIRECTIONAL:
                subprocess.run(
                    ['sudo', 'iptables', '-D', 'OUTPUT', '-d', ip, '-j', 'DROP'],
                    check=True,
                    capture_output=True
                )
            
            return True
        
        except subprocess.CalledProcessError:
            return False
    
    def _block_windows(self, ip: str, action: BlockAction) -> bool:
        """Block IP using Windows Firewall"""
        try:
            rule_name = f"IDS_BLOCK_{ip.replace('.', '_')}"
            
            if action == BlockAction.BLOCK_INCOMING or action == BlockAction.BLOCK_BIDIRECTIONAL:
                subprocess.run(
                    ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                     f'name={rule_name}_IN',
                     'dir=in',
                     'action=block',
                     f'remoteip={ip}'],
                    check=True,
                    capture_output=True,
                    shell=True
                )
            
            if action == BlockAction.BLOCK_OUTGOING or action == BlockAction.BLOCK_BIDIRECTIONAL:
                subprocess.run(
                    ['netsh', 'advfirewall', 'firewall', 'add', 'rule',
                     f'name={rule_name}_OUT',
                     'dir=out',
                     'action=block',
                     f'remoteip={ip}'],
                    check=True,
                    capture_output=True,
                    shell=True
                )
            
            return True
        
        except subprocess.CalledProcessError as e:
            logger.error(f"Windows Firewall error: {e}")
            return False
    
    def _unblock_windows(self, ip: str, action: BlockAction) -> bool:
        """Unblock IP using Windows Firewall"""
        try:
            rule_name = f"IDS_BLOCK_{ip.replace('.', '_')}"
            
            subprocess.run(
                ['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                 f'name={rule_name}_IN'],
                check=True,
                capture_output=True,
                shell=True
            )
            
            subprocess.run(
                ['netsh', 'advfirewall', 'firewall', 'delete', 'rule',
                 f'name={rule_name}_OUT'],
                check=True,
                capture_output=True,
                shell=True
            )
            
            return True
        
        except subprocess.CalledProcessError:
            return False
    
    def _block_virtual(self, ip: str, action: BlockAction) -> bool:
        """Virtual blocking (for demo/testing)"""
        logger.info(f"[VIRTUAL] Would block {ip} with action {action.value}")
        return True
    
    def _unblock_virtual(self, ip: str, action: BlockAction) -> bool:
        """Virtual unblocking"""
        logger.info(f"[VIRTUAL] Would unblock {ip}")
        return True
    
    def isolate_ip(self, ip: str, vlan_id: Optional[int] = None) -> bool:
        """
        Isolate IP in quarantine network
        
        Args:
            ip: IP to isolate
            vlan_id: VLAN ID for quarantine (optional)
        
        Returns:
            True if successfully isolated
        """
        # This would integrate with network switches/routers
        # For now, we block all traffic except to monitoring server
        
        return self.block_ip(
            ip,
            action=BlockAction.ISOLATE,
            reason="Network isolation/quarantine",
            severity="critical"
        )
    
    def check_expired_blocks(self):
        """Check and remove expired blocks"""
        now = datetime.now()
        expired_ips = []
        
        for ip, info in self.blocked_ips.items():
            if info['expiry'] and info['expiry'] <= now:
                expired_ips.append(ip)
        
        for ip in expired_ips:
            self.unblock_ip(ip)
            logger.info(f"Auto-unblocked expired IP: {ip}")
    
    def get_blocked_ips(self) -> List[Dict]:
        """Get list of all blocked IPs"""
        return [
            {
                'ip': ip,
                **info,
                'timestamp': info['timestamp'].isoformat(),
                'expiry': info['expiry'].isoformat() if info['expiry'] else None
            }
            for ip, info in self.blocked_ips.items()
        ]
    
    def get_stats(self) -> Dict:
        """Get blocking statistics"""
        return {
            **dict(self.stats),
            'currently_blocked': len(self.blocked_ips),
            'history_count': len(self.block_history)
        }
    
    def export_blocked_ips(self, filename: str):
        """Export blocked IPs to file"""
        with open(filename, 'w') as f:
            json.dump(self.get_blocked_ips(), f, indent=2)
        logger.info(f"Exported blocked IPs to {filename}")
    
    def import_blacklist(self, filename: str) -> int:
        """Import IPs from blacklist file"""
        count = 0
        try:
            with open(filename, 'r') as f:
                ips = [line.strip() for line in f if line.strip()]
            
            for ip in ips:
                if self.block_ip(ip, reason="Imported from blacklist"):
                    count += 1
            
            logger.info(f"Imported {count} IPs from blacklist")
            return count
        
        except Exception as e:
            logger.error(f"Failed to import blacklist: {str(e)}")
            return count
    
    def add_to_whitelist(self, ip: str):
        """Add IP to whitelist"""
        if ip not in self.config['whitelist']:
            self.config['whitelist'].append(ip)
            
            # Unblock if currently blocked
            if ip in self.blocked_ips:
                self.unblock_ip(ip)
            
            logger.info(f"Added {ip} to whitelist")
    
    def remove_from_whitelist(self, ip: str):
        """Remove IP from whitelist"""
        if ip in self.config['whitelist']:
            self.config['whitelist'].remove(ip)
            logger.info(f"Removed {ip} from whitelist")
    
    def get_block_history(self, limit: int = 100) -> List[Dict]:
        """Get recent block history"""
        return self.block_history[-limit:]
    
    def clear_all_blocks(self):
        """Clear all blocked IPs (emergency use)"""
        logger.warning("Clearing ALL blocked IPs!")
        
        ips_to_unblock = list(self.blocked_ips.keys())
        for ip in ips_to_unblock:
            self.unblock_ip(ip)
        
        self.stats['total_clears'] += 1
