"""
Malicious Traffic Generator for IDS Testing
Generates various attack patterns to test ML-based intrusion detection

WARNING: Use only in controlled environments for testing!
"""

import socket
import struct
import random
import time
import argparse
from scapy.all import IP, TCP, UDP, ICMP, Raw, send, sr1
from scapy.layers.http import HTTPRequest
import threading
import sys


class MaliciousTrafficGenerator:
    """Generate various types of malicious network traffic"""
    
    def __init__(self, target_ip="127.0.0.1", verbose=True):
        self.target_ip = target_ip
        self.verbose = verbose
        self.attack_count = 0
        
    def log(self, message):
        if self.verbose:
            print(f"[*] {message}")
    
    # ========================================================================
    # 1. PORT SCANNING ATTACKS
    # ========================================================================
    
    def syn_scan(self, ports=None, count=20):
        """SYN Scan (Nmap -sS) - Stealth scan"""
        self.log(f"Starting SYN Scan on {self.target_ip}")
        
        if ports is None:
            ports = [21, 22, 23, 25, 80, 443, 445, 3306, 3389, 5432, 
                    8080, 8443, 1433, 135, 139, 1521, 5900, 6379]
        
        for i in range(count):
            port = random.choice(ports)
            
            # Create SYN packet
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags='S',  # SYN flag
                seq=random.randint(1000, 100000)
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            if self.verbose and i % 5 == 0:
                print(f"  [-] SYN to port {port}")
            
            time.sleep(0.1)
        
        self.log(f"SYN Scan complete: {count} packets sent")
    
    def fin_scan(self, ports=None, count=15):
        """FIN Scan (Nmap -sF) - Stealthy scan"""
        self.log(f"Starting FIN Scan on {self.target_ip}")
        
        if ports is None:
            ports = [80, 443, 22, 3389, 445]
        
        for i in range(count):
            port = random.choice(ports)
            
            # FIN packet
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags='F',  # FIN flag only
                seq=random.randint(1000, 100000)
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            time.sleep(0.1)
        
        self.log(f"FIN Scan complete: {count} packets sent")
    
    def xmas_scan(self, ports=None, count=15):
        """XMAS Scan (Nmap -sX) - FIN+PSH+URG flags"""
        self.log(f"Starting XMAS Scan on {self.target_ip}")
        
        if ports is None:
            ports = [80, 443, 22, 3389, 445]
        
        for i in range(count):
            port = random.choice(ports)
            
            # XMAS packet (FIN, PSH, URG)
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags='FPU',  # FIN + PSH + URG
                seq=random.randint(1000, 100000)
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            time.sleep(0.1)
        
        self.log(f"XMAS Scan complete: {count} packets sent")
    
    def null_scan(self, ports=None, count=15):
        """NULL Scan (Nmap -sN) - No flags set"""
        self.log(f"Starting NULL Scan on {self.target_ip}")
        
        if ports is None:
            ports = [80, 443, 22, 3389, 445]
        
        for i in range(count):
            port = random.choice(ports)
            
            # NULL packet (no flags)
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags='',  # No flags
                seq=random.randint(1000, 100000)
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            time.sleep(0.1)
        
        self.log(f"NULL Scan complete: {count} packets sent")
    
    def port_sweep(self, port_range=(1, 1024), count=50):
        """Port Sweep - Scan many sequential ports"""
        self.log(f"Starting Port Sweep on {self.target_ip}")
        
        start_port = random.randint(port_range[0], port_range[1] - count)
        
        for i in range(count):
            port = start_port + i
            
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags='S',
                seq=random.randint(1000, 100000)
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            if self.verbose and i % 10 == 0:
                print(f"  [-] Scanning port {port}")
            
            time.sleep(0.05)
        
        self.log(f"Port Sweep complete: {count} ports scanned")
    
    # ========================================================================
    # 2. DOS/DDOS ATTACKS
    # ========================================================================
    
    def syn_flood(self, target_port=80, count=100):
        """SYN Flood Attack - TCP SYN flood"""
        self.log(f"Starting SYN Flood on {self.target_ip}:{target_port}")
        
        for i in range(count):
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=target_port,
                flags='S',
                seq=random.randint(1000, 100000)
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            if self.verbose and i % 20 == 0:
                print(f"  [-] SYN Flood: {i}/{count}")
            
            time.sleep(0.02)
        
        self.log(f"SYN Flood complete: {count} packets sent")
    
    def udp_flood(self, target_port=53, count=100):
        """UDP Flood Attack"""
        self.log(f"Starting UDP Flood on {self.target_ip}:{target_port}")
        
        for i in range(count):
            # Large random payload
            payload = ''.join(random.choices('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', k=random.randint(512, 2048)))
            
            pkt = IP(dst=self.target_ip) / UDP(
                sport=random.randint(1024, 65535),
                dport=target_port
            ) / Raw(load=payload)
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            if self.verbose and i % 20 == 0:
                print(f"  [-] UDP Flood: {i}/{count}")
            
            time.sleep(0.02)
        
        self.log(f"UDP Flood complete: {count} packets sent")
    
    def icmp_flood(self, count=100):
        """ICMP Flood (Ping flood)"""
        self.log(f"Starting ICMP Flood on {self.target_ip}")
        
        for i in range(count):
            pkt = IP(dst=self.target_ip) / ICMP() / Raw(load='X' * random.randint(56, 1500))
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            if self.verbose and i % 20 == 0:
                print(f"  [-] ICMP Flood: {i}/{count}")
            
            time.sleep(0.02)
        
        self.log(f"ICMP Flood complete: {count} packets sent")
    
    def slowloris(self, target_port=80, count=20):
        """Slowloris Attack - Slow HTTP requests"""
        self.log(f"Starting Slowloris on {self.target_ip}:{target_port}")
        
        for i in range(count):
            # Incomplete HTTP request
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=target_port,
                flags='PA'
            ) / Raw(load="GET / HTTP/1.1\r\nHost: example.com\r\n")
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            time.sleep(0.5)  # Slow requests
        
        self.log(f"Slowloris complete: {count} incomplete requests sent")
    
    # ========================================================================
    # 3. RECONNAISSANCE ATTACKS
    # ========================================================================
    
    def os_fingerprinting(self):
        """OS Fingerprinting attempt"""
        self.log(f"Starting OS Fingerprinting on {self.target_ip}")
        
        # Send packets with unusual TCP options
        pkt = IP(dst=self.target_ip) / TCP(
            dport=80,
            flags='S',
            options=[('MSS', 1460), ('NOP', None), ('WScale', 10), ('SAckOK', '')]
        )
        
        send(pkt, verbose=0)
        self.attack_count += 1
        
        self.log("OS Fingerprinting complete")
    
    def banner_grabbing(self, ports=None):
        """Banner Grabbing - Try to get service banners"""
        self.log(f"Starting Banner Grabbing on {self.target_ip}")
        
        if ports is None:
            ports = [21, 22, 23, 25, 80, 110, 143, 443, 3306]
        
        for port in ports:
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=port,
                flags='S'
            )
            
            send(pkt, verbose=0)
            self.attack_count += 1
            time.sleep(0.1)
        
        self.log(f"Banner Grabbing complete: {len(ports)} services probed")
    
    # ========================================================================
    # 4. EXPLOITATION ATTEMPTS
    # ========================================================================
    
    def sql_injection_traffic(self, target_port=3306, count=10):
        """Simulate SQL injection traffic patterns"""
        self.log(f"Starting SQL Injection traffic on {self.target_ip}:{target_port}")
        
        sql_payloads = [
            "' OR '1'='1",
            "admin'--",
            "' UNION SELECT NULL--",
            "1' AND '1'='1",
            "'; DROP TABLE users--"
        ]
        
        for i in range(count):
            payload = random.choice(sql_payloads)
            
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=target_port,
                flags='PA'
            ) / Raw(load=payload)
            
            send(pkt, verbose=0)
            self.attack_count += 1
            time.sleep(0.2)
        
        self.log(f"SQL Injection traffic complete: {count} packets sent")
    
    def buffer_overflow_attempt(self, target_port=9999, count=10):
        """Buffer overflow attempt - Send oversized packets"""
        self.log(f"Starting Buffer Overflow attempt on {self.target_ip}:{target_port}")
        
        for i in range(count):
            # Extremely large payload
            payload = 'A' * random.randint(5000, 10000)
            
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=target_port,
                flags='PA'
            ) / Raw(load=payload)
            
            send(pkt, verbose=0)
            self.attack_count += 1
            time.sleep(0.1)
        
        self.log(f"Buffer Overflow attempt complete: {count} packets sent")
    
    def ssh_bruteforce_simulation(self, target_port=22, count=30):
        """Simulate SSH brute force attack"""
        self.log(f"Starting SSH Brute Force simulation on {self.target_ip}:{target_port}")
        
        for i in range(count):
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=target_port,
                flags='PA'
            ) / Raw(load=f"SSH-2.0-OpenSSH_7.4 attempt_{i}")
            
            send(pkt, verbose=0)
            self.attack_count += 1
            time.sleep(0.15)
        
        self.log(f"SSH Brute Force simulation complete: {count} attempts")
    
    # ========================================================================
    # 5. DATA EXFILTRATION SIMULATION
    # ========================================================================
    
    def data_exfiltration(self, target_port=443, count=20):
        """Simulate data exfiltration - Large outbound traffic"""
        self.log(f"Starting Data Exfiltration simulation on {self.target_ip}:{target_port}")
        
        for i in range(count):
            # Large encrypted-looking payload
            payload = ''.join(random.choices('0123456789ABCDEFabcdef', k=random.randint(2000, 4000)))
            
            pkt = IP(dst=self.target_ip) / TCP(
                sport=random.randint(1024, 65535),
                dport=target_port,
                flags='PA'
            ) / Raw(load=payload)
            
            send(pkt, verbose=0)
            self.attack_count += 1
            
            if self.verbose and i % 5 == 0:
                print(f"  [-] Exfiltrating: {i}/{count}")
            
            time.sleep(0.1)
        
        self.log(f"Data Exfiltration simulation complete: {count} packets sent")
    
    # ========================================================================
    # COMBINED ATTACK SCENARIOS
    # ========================================================================
    
    def reconnaissance_attack(self):
        """Full reconnaissance attack scenario"""
        self.log("=" * 60)
        self.log("RECONNAISSANCE ATTACK SCENARIO")
        self.log("=" * 60)
        
        self.os_fingerprinting()
        time.sleep(1)
        
        self.banner_grabbing()
        time.sleep(1)
        
        self.syn_scan(count=25)
        
    def advanced_persistent_threat(self):
        """APT simulation - Multiple attack vectors"""
        self.log("=" * 60)
        self.log("ADVANCED PERSISTENT THREAT (APT) SIMULATION")
        self.log("=" * 60)
        
        # Phase 1: Reconnaissance
        self.log("Phase 1: Reconnaissance")
        self.syn_scan(count=15)
        time.sleep(2)
        
        # Phase 2: Vulnerability scanning
        self.log("Phase 2: Vulnerability Scanning")
        self.null_scan(count=10)
        time.sleep(2)
        
        # Phase 3: Exploitation attempts
        self.log("Phase 3: Exploitation")
        self.ssh_bruteforce_simulation(count=20)
        time.sleep(2)
        
        # Phase 4: Data exfiltration
        self.log("Phase 4: Data Exfiltration")
        self.data_exfiltration(count=15)
    
    def full_attack_suite(self):
        """Run all attack types"""
        self.log("=" * 60)
        self.log("FULL ATTACK SUITE")
        self.log("=" * 60)
        
        attacks = [
            ("SYN Scan", lambda: self.syn_scan(count=20)),
            ("FIN Scan", lambda: self.fin_scan(count=15)),
            ("XMAS Scan", lambda: self.xmas_scan(count=15)),
            ("NULL Scan", lambda: self.null_scan(count=15)),
            ("Port Sweep", lambda: self.port_sweep(count=30)),
            ("SYN Flood", lambda: self.syn_flood(count=50)),
            ("UDP Flood", lambda: self.udp_flood(count=50)),
            ("ICMP Flood", lambda: self.icmp_flood(count=50)),
            ("SQL Injection", lambda: self.sql_injection_traffic(count=10)),
            ("SSH Brute Force", lambda: self.ssh_bruteforce_simulation(count=20)),
            ("Data Exfiltration", lambda: self.data_exfiltration(count=15))
        ]
        
        for name, attack in attacks:
            self.log(f"\n>>> {name}")
            attack()
            time.sleep(2)
        
        self.log("=" * 60)
        self.log(f"ATTACK SUITE COMPLETE - Total packets: {self.attack_count}")
        self.log("=" * 60)


def main():
    parser = argparse.ArgumentParser(description='Malicious Traffic Generator for IDS Testing')
    parser.add_argument('-t', '--target', default='127.0.0.1', help='Target IP (default: 127.0.0.1)')
    parser.add_argument('-a', '--attack', choices=[
        'syn_scan', 'fin_scan', 'xmas_scan', 'null_scan', 'port_sweep',
        'syn_flood', 'udp_flood', 'icmp_flood', 'slowloris',
        'sql_injection', 'ssh_bruteforce', 'data_exfil',
        'reconnaissance', 'apt', 'full'
    ], default='full', help='Attack type to perform')
    parser.add_argument('-c', '--count', type=int, default=None, help='Number of packets/attempts')
    parser.add_argument('-q', '--quiet', action='store_true', help='Quiet mode')
    
    args = parser.parse_args()
    
    print(f"""
╔══════════════════════════════════════════════════════════════╗
║          MALICIOUS TRAFFIC GENERATOR FOR IDS TESTING         ║
║                                                              ║
║  WARNING: Use only in controlled test environments!         ║
║  Target: {args.target:48}║
║  Attack: {args.attack:48}║
╚══════════════════════════════════════════════════════════════╝
""")
    
    try:
        generator = MaliciousTrafficGenerator(
            target_ip=args.target,
            verbose=not args.quiet
        )
        
        # Map attack names to methods
        attack_map = {
            'syn_scan': lambda: generator.syn_scan(count=args.count or 20),
            'fin_scan': lambda: generator.fin_scan(count=args.count or 15),
            'xmas_scan': lambda: generator.xmas_scan(count=args.count or 15),
            'null_scan': lambda: generator.null_scan(count=args.count or 15),
            'port_sweep': lambda: generator.port_sweep(count=args.count or 50),
            'syn_flood': lambda: generator.syn_flood(count=args.count or 100),
            'udp_flood': lambda: generator.udp_flood(count=args.count or 100),
            'icmp_flood': lambda: generator.icmp_flood(count=args.count or 100),
            'slowloris': lambda: generator.slowloris(count=args.count or 20),
            'sql_injection': lambda: generator.sql_injection_traffic(count=args.count or 10),
            'ssh_bruteforce': lambda: generator.ssh_bruteforce_simulation(count=args.count or 30),
            'data_exfil': lambda: generator.data_exfiltration(count=args.count or 20),
            'reconnaissance': generator.reconnaissance_attack,
            'apt': generator.advanced_persistent_threat,
            'full': generator.full_attack_suite
        }
        
        # Execute selected attack
        attack_map[args.attack]()
        
        print(f"\n[✓] Attack complete! Total packets sent: {generator.attack_count}")
        print(f"[*] Check your IDS for detections on {args.target}")
        
    except KeyboardInterrupt:
        print("\n[!] Attack interrupted by user")
        sys.exit(0)
    except PermissionError:
        print("\n[!] ERROR: Root/Administrator privileges required for packet injection")
        print("[*] Run with: sudo python test_malicious_traffic.py (Linux)")
        print("[*] Run as Administrator (Windows)")
        sys.exit(1)
    except Exception as e:
        print(f"\n[!] ERROR: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
