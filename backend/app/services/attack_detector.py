"""
Advanced Network Attack Detection Engine
Detects wide range of attacks including sophisticated network-level threats
"""

import numpy as np
import pandas as pd
from typing import Dict, List, Tuple, Optional
from datetime import datetime, timedelta
from collections import defaultdict, Counter
import logging
from enum import Enum

logger = logging.getLogger(__name__)


class AttackType(Enum):
    """Comprehensive attack taxonomy"""
    
    # Layer 3/4 Attacks (Network/Transport Layer)
    SYN_FLOOD = "SYN Flood DDoS"
    UDP_FLOOD = "UDP Flood DDoS"
    ICMP_FLOOD = "ICMP Flood (Ping of Death)"
    ACK_FLOOD = "ACK Flood"
    FIN_FLOOD = "FIN Flood"
    RST_FLOOD = "RST Flood"
    FRAGMENTATION = "IP Fragmentation Attack"
    SMURF = "Smurf Attack"
    LAND = "LAND Attack"
    TEARDROP = "Teardrop Attack"
    
    # Layer 7 Attacks (Application Layer)
    HTTP_FLOOD = "HTTP Flood DDoS"
    SLOWLORIS = "Slowloris"
    SLOW_POST = "Slow POST Attack"
    RUDY = "R.U.D.Y (Slow Read)"
    DNS_AMPLIFICATION = "DNS Amplification"
    NTP_AMPLIFICATION = "NTP Amplification"
    MEMCACHED_AMPLIFICATION = "Memcached Amplification"
    
    # Reconnaissance Attacks
    PORT_SCAN = "Port Scan"
    NETWORK_SCAN = "Network Scan"
    OS_FINGERPRINTING = "OS Fingerprinting"
    SERVICE_ENUMERATION = "Service Enumeration"
    BANNER_GRABBING = "Banner Grabbing"
    VULN_SCAN = "Vulnerability Scan"
    
    # Exploitation Attacks
    BUFFER_OVERFLOW = "Buffer Overflow"
    SQL_INJECTION = "SQL Injection"
    XSS = "Cross-Site Scripting"
    COMMAND_INJECTION = "Command Injection"
    CODE_INJECTION = "Code Injection"
    PATH_TRAVERSAL = "Path Traversal"
    XXE = "XML External Entity"
    SSRF = "Server-Side Request Forgery"
    
    # Protocol Attacks
    ARP_SPOOFING = "ARP Spoofing"
    DNS_SPOOFING = "DNS Spoofing"
    DHCP_STARVATION = "DHCP Starvation"
    BGP_HIJACKING = "BGP Hijacking"
    MITM = "Man-in-the-Middle"
    SESSION_HIJACKING = "Session Hijacking"
    
    # Advanced Persistent Threats
    APT_BEACON = "APT Command & Control Beacon"
    DATA_EXFILTRATION = "Data Exfiltration"
    LATERAL_MOVEMENT = "Lateral Movement"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    PERSISTENCE = "Persistence Mechanism"
    
    # Malware & Ransomware
    RANSOMWARE = "Ransomware Activity"
    TROJAN = "Trojan Communication"
    BOTNET = "Botnet Activity"
    CRYPTOMINING = "Cryptomining"
    WORM = "Worm Propagation"
    
    # Zero-Day & Advanced
    ZERO_DAY = "Zero-Day Exploit"
    POLYMORPHIC = "Polymorphic Malware"
    TUNNELING = "Covert Tunneling"
    STEGANOGRAPHY = "Steganography"
    
    # Insider Threats
    DATA_LEAK = "Data Leak"
    UNAUTHORIZED_ACCESS = "Unauthorized Access"
    POLICY_VIOLATION = "Security Policy Violation"
    
    UNKNOWN = "Unknown Attack"


class AttackDetector:
    """
    Advanced attack detection with behavioral analysis
    """
    
    def __init__(self):
        self.connection_tracker = defaultdict(lambda: {
            'syn_count': 0,
            'ack_count': 0,
            'fin_count': 0,
            'rst_count': 0,
            'packet_count': 0,
            'byte_count': 0,
            'start_time': None,
            'ports_contacted': set(),
            'flags': []
        })
        
        self.ip_reputation = defaultdict(lambda: {
            'attack_score': 0,
            'anomaly_count': 0,
            'last_seen': None,
            'attack_types': []
        })
        
        # Thresholds for detection
        self.thresholds = {
            'syn_flood': 100,  # SYN packets per second
            'port_scan': 20,   # Ports in 60 seconds
            'packet_rate': 1000,  # Packets per second
            'connection_rate': 50,  # New connections per second
        }
    
    def detect_attacks(self, packet_data: Dict) -> Tuple[bool, List[AttackType], float]:
        """
        Comprehensive attack detection
        
        Returns:
            (is_attack, attack_types, confidence_score)
        """
        
        detected_attacks = []
        max_confidence = 0.0
        
        # Layer 3/4 Detection
        l3_l4_attacks, l3_l4_conf = self._detect_layer3_4_attacks(packet_data)
        detected_attacks.extend(l3_l4_attacks)
        max_confidence = max(max_confidence, l3_l4_conf)
        
        # Layer 7 Detection
        l7_attacks, l7_conf = self._detect_layer7_attacks(packet_data)
        detected_attacks.extend(l7_attacks)
        max_confidence = max(max_confidence, l7_conf)
        
        # Reconnaissance Detection
        recon_attacks, recon_conf = self._detect_reconnaissance(packet_data)
        detected_attacks.extend(recon_attacks)
        max_confidence = max(max_confidence, recon_conf)
        
        # Protocol Attacks
        protocol_attacks, protocol_conf = self._detect_protocol_attacks(packet_data)
        detected_attacks.extend(protocol_attacks)
        max_confidence = max(max_confidence, protocol_conf)
        
        # APT Detection
        apt_attacks, apt_conf = self._detect_apt_behavior(packet_data)
        detected_attacks.extend(apt_attacks)
        max_confidence = max(max_confidence, apt_conf)
        
        # Behavioral Anomaly
        anomaly_attacks, anomaly_conf = self._detect_behavioral_anomaly(packet_data)
        detected_attacks.extend(anomaly_attacks)
        max_confidence = max(max_confidence, anomaly_conf)
        
        is_attack = len(detected_attacks) > 0
        
        if is_attack:
            # Update IP reputation
            src_ip = packet_data.get('src_ip')
            if src_ip:
                self.ip_reputation[src_ip]['attack_score'] += max_confidence
                self.ip_reputation[src_ip]['anomaly_count'] += 1
                self.ip_reputation[src_ip]['attack_types'].extend(detected_attacks)
                self.ip_reputation[src_ip]['last_seen'] = datetime.now()
        
        return is_attack, detected_attacks, max_confidence
    
    def _detect_layer3_4_attacks(self, packet_data: Dict) -> Tuple[List[AttackType], float]:
        """Detect network and transport layer attacks"""
        attacks = []
        confidence = 0.0
        
        src_ip = packet_data.get('src_ip')
        dst_ip = packet_data.get('dst_ip')
        protocol = packet_data.get('protocol', '').upper()
        flags = packet_data.get('tcp_flags', [])
        packet_size = packet_data.get('packet_size', 0)
        
        # SYN Flood Detection
        if 'SYN' in flags and 'ACK' not in flags:
            self.connection_tracker[src_ip]['syn_count'] += 1
            if self.connection_tracker[src_ip]['syn_count'] > self.thresholds['syn_flood']:
                attacks.append(AttackType.SYN_FLOOD)
                confidence = max(confidence, 0.95)
        
        # UDP Flood
        if protocol == 'UDP':
            self.connection_tracker[src_ip]['packet_count'] += 1
            if self.connection_tracker[src_ip]['packet_count'] > self.thresholds['packet_rate']:
                attacks.append(AttackType.UDP_FLOOD)
                confidence = max(confidence, 0.92)
        
        # ICMP Flood
        if protocol == 'ICMP':
            self.connection_tracker[src_ip]['packet_count'] += 1
            if self.connection_tracker[src_ip]['packet_count'] > 100:
                attacks.append(AttackType.ICMP_FLOOD)
                confidence = max(confidence, 0.90)
        
        # ACK Flood
        if 'ACK' in flags and 'SYN' not in flags:
            self.connection_tracker[src_ip]['ack_count'] += 1
            if self.connection_tracker[src_ip]['ack_count'] > 200:
                attacks.append(AttackType.ACK_FLOOD)
                confidence = max(confidence, 0.88)
        
        # FIN/RST Floods
        if 'FIN' in flags:
            self.connection_tracker[src_ip]['fin_count'] += 1
            if self.connection_tracker[src_ip]['fin_count'] > 150:
                attacks.append(AttackType.FIN_FLOOD)
                confidence = max(confidence, 0.87)
        
        if 'RST' in flags:
            self.connection_tracker[src_ip]['rst_count'] += 1
            if self.connection_tracker[src_ip]['rst_count'] > 150:
                attacks.append(AttackType.RST_FLOOD)
                confidence = max(confidence, 0.87)
        
        # Fragmentation Attack
        if packet_data.get('fragmented', False) and packet_data.get('fragment_offset', 0) > 0:
            attacks.append(AttackType.FRAGMENTATION)
            confidence = max(confidence, 0.85)
        
        # LAND Attack (same src and dst)
        if src_ip == dst_ip:
            attacks.append(AttackType.LAND)
            confidence = max(confidence, 0.99)
        
        # Abnormal packet sizes
        if packet_size > 65535 or packet_size < 20:
            attacks.append(AttackType.TEARDROP)
            confidence = max(confidence, 0.90)
        
        return attacks, confidence
    
    def _detect_layer7_attacks(self, packet_data: Dict) -> Tuple[List[AttackType], float]:
        """Detect application layer attacks"""
        attacks = []
        confidence = 0.0
        
        payload = packet_data.get('payload', '').lower()
        dst_port = packet_data.get('dst_port', 0)
        src_ip = packet_data.get('src_ip')
        
        # HTTP-based attacks
        if dst_port in [80, 8080, 443]:
            # HTTP Flood
            if 'get' in payload or 'post' in payload:
                self.connection_tracker[src_ip]['packet_count'] += 1
                if self.connection_tracker[src_ip]['packet_count'] > 500:
                    attacks.append(AttackType.HTTP_FLOOD)
                    confidence = max(confidence, 0.93)
            
            # Slowloris (incomplete requests)
            if 'connection: keep-alive' in payload and len(payload) < 100:
                attacks.append(AttackType.SLOWLORIS)
                confidence = max(confidence, 0.88)
            
            # Slow POST
            if 'content-length:' in payload and 'expect: 100-continue' in payload:
                attacks.append(AttackType.SLOW_POST)
                confidence = max(confidence, 0.87)
        
        # DNS Amplification
        if dst_port == 53 and packet_data.get('packet_size', 0) > 512:
            attacks.append(AttackType.DNS_AMPLIFICATION)
            confidence = max(confidence, 0.91)
        
        # NTP Amplification
        if dst_port == 123 and 'monlist' in payload:
            attacks.append(AttackType.NTP_AMPLIFICATION)
            confidence = max(confidence, 0.94)
        
        # Memcached Amplification
        if dst_port == 11211:
            attacks.append(AttackType.MEMCACHED_AMPLIFICATION)
            confidence = max(confidence, 0.92)
        
        # SQL Injection patterns
        sql_patterns = ['union select', 'or 1=1', 'drop table', '--', "';", 'exec(']
        if any(pattern in payload for pattern in sql_patterns):
            attacks.append(AttackType.SQL_INJECTION)
            confidence = max(confidence, 0.96)
        
        # XSS patterns
        xss_patterns = ['<script>', 'javascript:', 'onerror=', 'onload=']
        if any(pattern in payload for pattern in xss_patterns):
            attacks.append(AttackType.XSS)
            confidence = max(confidence, 0.94)
        
        # Command Injection
        cmd_patterns = ['&&', '||', ';', '`', '$(', '|']
        if any(pattern in payload for pattern in cmd_patterns) and ('bin' in payload or 'sh' in payload):
            attacks.append(AttackType.COMMAND_INJECTION)
            confidence = max(confidence, 0.95)
        
        return attacks, confidence
    
    def _detect_reconnaissance(self, packet_data: Dict) -> Tuple[List[AttackType], float]:
        """Detect scanning and reconnaissance"""
        attacks = []
        confidence = 0.0
        
        src_ip = packet_data.get('src_ip')
        dst_port = packet_data.get('dst_port', 0)
        flags = packet_data.get('tcp_flags', [])
        
        # Track ports contacted
        if dst_port:
            self.connection_tracker[src_ip]['ports_contacted'].add(dst_port)
        
        # Port Scan Detection
        unique_ports = len(self.connection_tracker[src_ip]['ports_contacted'])
        if unique_ports > self.thresholds['port_scan']:
            attacks.append(AttackType.PORT_SCAN)
            confidence = max(confidence, 0.98)
        
        # SYN Scan
        if 'SYN' in flags and 'ACK' not in flags and unique_ports > 10:
            attacks.append(AttackType.PORT_SCAN)
            confidence = max(confidence, 0.97)
        
        # FIN Scan
        if 'FIN' in flags and unique_ports > 10:
            attacks.append(AttackType.PORT_SCAN)
            confidence = max(confidence, 0.96)
        
        # NULL Scan (no flags)
        if not flags and unique_ports > 5:
            attacks.append(AttackType.PORT_SCAN)
            confidence = max(confidence, 0.95)
        
        # XMAS Scan (FIN, PSH, URG)
        if all(f in flags for f in ['FIN', 'PSH', 'URG']):
            attacks.append(AttackType.PORT_SCAN)
            confidence = max(confidence, 0.97)
        
        # Banner Grabbing
        if dst_port in [21, 22, 23, 25, 80, 110, 143, 443, 3306, 5432]:
            attacks.append(AttackType.BANNER_GRABBING)
            confidence = max(confidence, 0.75)
        
        return attacks, confidence
    
    def _detect_protocol_attacks(self, packet_data: Dict) -> Tuple[List[AttackType], float]:
        """Detect protocol-level attacks"""
        attacks = []
        confidence = 0.0
        
        protocol = packet_data.get('protocol', '').upper()
        
        # ARP Spoofing detection (would need ARP table monitoring)
        if protocol == 'ARP':
            attacks.append(AttackType.ARP_SPOOFING)
            confidence = max(confidence, 0.80)
        
        # DNS Spoofing
        if packet_data.get('dst_port') == 53 and packet_data.get('response_code') == 'NXDOMAIN':
            attacks.append(AttackType.DNS_SPOOFING)
            confidence = max(confidence, 0.82)
        
        return attacks, confidence
    
    def _detect_apt_behavior(self, packet_data: Dict) -> Tuple[List[AttackType], float]:
        """Detect Advanced Persistent Threat indicators"""
        attacks = []
        confidence = 0.0
        
        payload = packet_data.get('payload', '').lower()
        dst_port = packet_data.get('dst_port', 0)
        packet_size = packet_data.get('packet_size', 0)
        
        # C2 Beacon Detection (regular small packets to same destination)
        if 10 < packet_size < 200 and dst_port not in [80, 443]:
            attacks.append(AttackType.APT_BEACON)
            confidence = max(confidence, 0.75)
        
        # Data Exfiltration (large outbound transfers)
        if packet_size > 10000 and packet_data.get('direction') == 'outbound':
            attacks.append(AttackType.DATA_EXFILTRATION)
            confidence = max(confidence, 0.78)
        
        # Covert Tunneling (unusual protocols or ports)
        if dst_port in [53, 123, 161] and packet_size > 512:
            attacks.append(AttackType.TUNNELING)
            confidence = max(confidence, 0.80)
        
        return attacks, confidence
    
    def _detect_behavioral_anomaly(self, packet_data: Dict) -> Tuple[List[AttackType], float]:
        """ML-based behavioral anomaly detection"""
        attacks = []
        confidence = 0.0
        
        # Extract features for ML model
        features = self._extract_features(packet_data)
        
        # Calculate anomaly score (simplified - replace with actual ML model)
        anomaly_score = self._calculate_anomaly_score(features)
        
        if anomaly_score > 0.85:
            attacks.append(AttackType.ZERO_DAY)
            confidence = anomaly_score
        
        return attacks, confidence
    
    def _extract_features(self, packet_data: Dict) -> np.ndarray:
        """Extract features for ML analysis"""
        features = [
            packet_data.get('packet_size', 0),
            len(packet_data.get('tcp_flags', [])),
            packet_data.get('dst_port', 0),
            packet_data.get('protocol_numeric', 0),
            len(packet_data.get('payload', '')),
        ]
        return np.array(features)
    
    def _calculate_anomaly_score(self, features: np.ndarray) -> float:
        """Calculate anomaly score (placeholder for ML model)"""
        # This would use your trained Isolation Forest/Autoencoder
        # For now, simple heuristic
        if np.max(features) > 1000 or np.min(features) < 0:
            return 0.9
        return 0.3
    
    def get_ip_reputation(self, ip: str) -> Dict:
        """Get reputation score for an IP"""
        return self.ip_reputation.get(ip, {
            'attack_score': 0,
            'anomaly_count': 0,
            'last_seen': None,
            'attack_types': []
        })
    
    def should_block_ip(self, ip: str, threshold: float = 0.8) -> bool:
        """Determine if IP should be blocked"""
        reputation = self.get_ip_reputation(ip)
        
        # Block if attack score is high
        if reputation['attack_score'] > threshold:
            return True
        
        # Block if multiple attack types detected
        if len(set(reputation['attack_types'])) >= 3:
            return True
        
        # Block if high anomaly count
        if reputation['anomaly_count'] > 5:
            return True
        
        return False
    
    def reset_tracking(self, ip: Optional[str] = None):
        """Reset tracking for an IP or all IPs"""
        if ip:
            if ip in self.connection_tracker:
                del self.connection_tracker[ip]
            if ip in self.ip_reputation:
                del self.ip_reputation[ip]
        else:
            self.connection_tracker.clear()
            self.ip_reputation.clear()
