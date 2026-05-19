from fastapi import APIRouter, Depends, Query, BackgroundTasks
from typing import List, Optional, Dict
from datetime import datetime, timedelta
from collections import deque, defaultdict
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, conf
from pydantic import BaseModel
from sqlalchemy.orm import Session
import threading
import logging
import time

from app.database import get_db
from app.models import Alert
from app.services.ml_detector import ml_detector

logger = logging.getLogger(__name__)

router = APIRouter()

class InterfaceInfo(BaseModel):
    name: str
    description: str
    guid: str

class TrafficPacket(BaseModel):
    id: int
    timestamp: datetime
    sourceIp: str
    sourcePort: int
    destIp: str
    destPort: int
    protocol: str
    packetSize: int
    threatLevel: str
    attackType: Optional[str] = None
    confidence: Optional[float] = None
    interface: Optional[str] = None

# Global packet buffer for real-time capture (unlimited like Wireshark)
packet_buffer = deque(maxlen=100000)  # Increased to 100k packets
packet_counter = 0
capture_active = False
capture_thread = None
selected_interface = None  # None = capture all interfaces
db_session = None  # Database session for creating alerts
ml_detection_enabled = True  # Enable/disable ML detection

# Nmap & Port Scan Detection State
scan_tracker: Dict[str, Dict] = defaultdict(lambda: {
    'ports': set(),
    'syn_count': 0,
    'fin_count': 0,
    'null_count': 0,
    'xmas_count': 0,
    'ack_count': 0,
    'first_seen': None,
    'last_seen': None,
    'packet_sizes': []
})

def create_alert_from_threat(packet_data, threat_level, attack_type, confidence):
    """Create an alert in the database for detected threats"""
    global db_session
    
    if not db_session or threat_level == "normal":
        return
    
    try:
        # Map threat levels to severity
        severity_map = {
            "low": "low",
            "medium": "medium",
            "high": "high",
            "critical": "critical"
        }
        
        # Create alert object
        alert = Alert(
            sensor_id="live_capture",
            timestamp=packet_data.get("timestamp", datetime.utcnow()),
            attack_type=attack_type or "Unknown",
            severity=severity_map.get(threat_level, "medium"),
            confidence=confidence or 0.5,
            source_ip=packet_data.get("sourceIp", ""),
            dest_ip=packet_data.get("destIp", ""),
            source_port=packet_data.get("sourcePort", 0),
            dest_port=packet_data.get("destPort", 0),
            protocol=packet_data.get("protocol", ""),
            features={
                "packet_size": packet_data.get("packetSize", 0),
                "tcp_flags": packet_data.get("tcp_flags", ""),
                "interface": packet_data.get("interface", "unknown")
            },
            model_used="Real-time Heuristic Detection"
        )
        
        db_session.add(alert)
        db_session.commit()
        logger.info(f"[ALERT] Created alert for {attack_type} from {packet_data.get('sourceIp')} (severity: {severity_map.get(threat_level)})")
        
    except Exception as e:
        logger.error(f"Error creating alert: {e}")
        db_session.rollback()

def detect_nmap_scan(src_ip, dst_port, tcp_flags, packet_size, protocol):
    """Advanced Nmap scan detection"""
    global scan_tracker
    
    if protocol != "TCP":
        return None, None, None
    
    tracker = scan_tracker[src_ip]
    current_time = time.time()
    
    # Initialize tracker
    if tracker['first_seen'] is None:
        tracker['first_seen'] = current_time
    tracker['last_seen'] = current_time
    tracker['ports'].add(dst_port)
    tracker['packet_sizes'].append(packet_size)
    
    scan_type = None
    threat_level = "normal"
    confidence = 0.0
    
    # Clean old scan data (older than 60 seconds)
    if current_time - tracker['first_seen'] > 60:
        tracker['ports'].clear()
        tracker['syn_count'] = 0
        tracker['fin_count'] = 0
        tracker['null_count'] = 0
        tracker['xmas_count'] = 0
        tracker['ack_count'] = 0
        tracker['first_seen'] = current_time
        tracker['packet_sizes'].clear()
    
    # Detect scan patterns
    time_window = current_time - tracker['first_seen']
    port_count = len(tracker['ports'])
    
    # SYN Scan (half-open scan) - Most common Nmap default
    if tcp_flags == 'S':  # SYN only
        tracker['syn_count'] += 1
        if tracker['syn_count'] > 5 and port_count > 3:
            scan_type = "Nmap SYN Scan (Stealth)"
            threat_level = "high"
            confidence = min(0.9, 0.7 + (port_count / 100))
    
    # FIN Scan - Nmap -sF
    elif tcp_flags == 'F':  # FIN only
        tracker['fin_count'] += 1
        if tracker['fin_count'] > 3:
            scan_type = "Nmap FIN Scan"
            threat_level = "high"
            confidence = 0.85
    
    # NULL Scan - Nmap -sN (no flags)
    elif tcp_flags == '':  # No flags
        tracker['null_count'] += 1
        if tracker['null_count'] > 3:
            scan_type = "Nmap NULL Scan"
            threat_level = "high"
            confidence = 0.88
    
    # XMAS Scan - Nmap -sX (FIN+PSH+URG)
    elif 'F' in tcp_flags and 'P' in tcp_flags and 'U' in tcp_flags:
        tracker['xmas_count'] += 1
        if tracker['xmas_count'] > 3:
            scan_type = "Nmap XMAS Scan"
            threat_level = "critical"
            confidence = 0.92
    
    # ACK Scan - Nmap -sA (ACK only)
    elif tcp_flags == 'A':  # ACK only
        tracker['ack_count'] += 1
        if tracker['ack_count'] > 5 and port_count > 3:
            scan_type = "Nmap ACK Scan (Firewall Evasion)"
            threat_level = "high"
            confidence = 0.87
    
    # Port sweep detection (many ports in short time)
    if port_count > 10 and time_window < 10:
        if not scan_type:
            scan_type = "Port Sweep"
        threat_level = "high"
        confidence = max(confidence, min(0.95, 0.75 + (port_count / 50)))
    
    # Sequential port scanning pattern
    if port_count > 5:
        sorted_ports = sorted(list(tracker['ports']))
        sequential = sum(1 for i in range(len(sorted_ports)-1) if sorted_ports[i+1] - sorted_ports[i] <= 5)
        if sequential > port_count * 0.6:  # 60% sequential
            if not scan_type:
                scan_type = "Sequential Port Scan"
            threat_level = "high"
            confidence = max(confidence, 0.82)
    
    # Small packet size pattern (typical for scans)
    if len(tracker['packet_sizes']) > 5:
        avg_size = sum(tracker['packet_sizes']) / len(tracker['packet_sizes'])
        if avg_size < 100:
            confidence = min(1.0, confidence + 0.1)
    
    return threat_level, scan_type, confidence

def analyze_threat(packet_data):
    """Analyze packet for threats with advanced Nmap detection and ML models"""
    global ml_detection_enabled
    
    # First, try ML detection if enabled
    if ml_detection_enabled:
        ml_threat, ml_attack_type, ml_confidence = ml_detector.predict(packet_data)
        
        # If ML model detected a threat, use it
        if ml_threat and ml_threat != "normal":
            logger.debug(f"ML detected: {ml_attack_type} (confidence: {ml_confidence:.2f})")
            return ml_threat, f"ML: {ml_attack_type}", ml_confidence
    
    # Fallback to heuristic detection
    threat_level = "normal"
    attack_type = None
    confidence = None
    
    protocol = packet_data.get("protocol", "")
    src_ip = packet_data.get("sourceIp", "")
    src_port = packet_data.get("sourcePort", 0)
    dst_port = packet_data.get("destPort", 0)
    packet_size = packet_data.get("packetSize", 0)
    tcp_flags = packet_data.get("tcp_flags", "")
    
    # Advanced Nmap & Port Scan Detection
    scan_threat, scan_type, scan_confidence = detect_nmap_scan(src_ip, dst_port, tcp_flags, packet_size, protocol)
    if scan_type:
        return scan_threat, scan_type, scan_confidence
    
    # Suspicious ports
    suspicious_ports = [3389, 445, 135, 139, 1433, 3306, 5432]
    if dst_port in suspicious_ports:
        threat_level = "low"
        attack_type = "Suspicious Port Access"
        confidence = 0.65
    
    # Large packet potential DDoS
    if packet_size > 10000:
        threat_level = "high"
        attack_type = "Potential DDoS"
        confidence = 0.80
    
    # SSH brute force (many SSH connections)
    if dst_port == 22 and protocol == "TCP":
        threat_level = "medium"
        attack_type = "SSH Connection"
        confidence = 0.70
    
    # SQL injection attempts (SQL ports)
    if dst_port in [1433, 3306, 5432]:
        threat_level = "high"
        attack_type = "Database Access Attempt"
        confidence = 0.85
    
    return threat_level, attack_type, confidence

def packet_callback(packet):
    """Callback function for each captured packet"""
    global packet_counter
    
    try:
        if IP in packet:
            packet_counter += 1
            
            # Extract packet information
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            packet_size = len(packet)
            protocol = "IP"
            src_port = 0
            dst_port = 0
            
            # Determine protocol and ports
            tcp_flags = ""
            if TCP in packet:
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                
                # Extract TCP flags for Nmap detection
                flags = packet[TCP].flags
                if flags & 0x02: tcp_flags += 'S'  # SYN
                if flags & 0x10: tcp_flags += 'A'  # ACK
                if flags & 0x01: tcp_flags += 'F'  # FIN
                if flags & 0x04: tcp_flags += 'R'  # RST
                if flags & 0x08: tcp_flags += 'P'  # PSH
                if flags & 0x20: tcp_flags += 'U'  # URG
                
                # HTTP/HTTPS detection
                if dst_port == 80:
                    protocol = "HTTP"
                elif dst_port == 443:
                    protocol = "HTTPS"
                elif dst_port == 22:
                    protocol = "SSH"
                elif dst_port == 21:
                    protocol = "FTP"
                elif dst_port == 25 or dst_port == 587:
                    protocol = "SMTP"
                    
            elif UDP in packet:
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                
                # DNS detection
                if dst_port == 53 or src_port == 53:
                    protocol = "DNS"
                elif dst_port == 67 or dst_port == 68:
                    protocol = "DHCP"
                    
            elif ICMP in packet:
                protocol = "ICMP"
            
            # Get interface name as string
            interface_name = "unknown"
            if hasattr(packet, 'sniffed_on'):
                iface = packet.sniffed_on
                # Convert NetworkInterface object to string
                if hasattr(iface, 'name'):
                    interface_name = str(iface.name)
                elif hasattr(iface, 'description'):
                    interface_name = str(iface.description)
                else:
                    interface_name = str(iface)
            
            # Create packet data
            packet_data = {
                "id": packet_counter,
                "timestamp": datetime.utcnow(),
                "sourceIp": src_ip,
                "sourcePort": src_port,
                "destIp": dst_ip,
                "destPort": dst_port,
                "protocol": protocol,
                "packetSize": packet_size,
                "tcp_flags": tcp_flags,
                "interface": interface_name
            }
            
            # Analyze for threats
            threat_level, attack_type, confidence = analyze_threat(packet_data)
            packet_data["threatLevel"] = threat_level
            packet_data["attackType"] = attack_type
            packet_data["confidence"] = confidence
            
            # Create alert in database if threat detected
            if threat_level in ["medium", "high", "critical"]:
                create_alert_from_threat(packet_data, threat_level, attack_type, confidence)
            
            # Add to buffer
            packet_buffer.append(packet_data)
            
    except Exception as e:
        logger.error(f"Error processing packet: {e}")

def start_packet_capture():
    """Start capturing packets from selected or all network interfaces"""
    global capture_active, selected_interface
    
    try:
        interfaces = get_if_list()
        
        if selected_interface and selected_interface in interfaces:
            logger.info(f"[CAPTURE] Starting REAL packet capture on interface: {selected_interface}")
            iface = selected_interface
        else:
            logger.info("[CAPTURE] Starting REAL packet capture on ALL network interfaces...")
            logger.info(f"[INFO] Available interfaces: {interfaces}")
            iface = None
        
        # Capture on specified interface or all
        capture_active = True
        if iface:
            sniff(iface=iface, prn=packet_callback, store=False, stop_filter=lambda x: not capture_active)
        else:
            sniff(prn=packet_callback, store=False, stop_filter=lambda x: not capture_active)
        
    except PermissionError:
        logger.error("[ERROR] Permission denied! Run as Administrator to capture packets")
        capture_active = False
    except Exception as e:
        logger.error(f"[ERROR] Error in packet capture: {e}")
        capture_active = False

@router.get("/live/stream", response_model=List[TrafficPacket])
async def get_live_traffic_stream(
    limit: int = Query(default=100, ge=1, le=10000)
):
    """
    Get live network traffic stream from REAL packet capture.
    Supports up to 10,000 packets per request like Wireshark.
    """
    # Return packets from the real capture buffer
    packets = []
    
    # Get the most recent packets from buffer
    buffer_list = list(packet_buffer)
    
    # Return the last 'limit' packets (default 100, max 10k)
    if len(buffer_list) > 0:
        packets = buffer_list[-limit:] if len(buffer_list) >= limit else buffer_list
    
    return packets

@router.get("/statistics")
async def get_traffic_statistics(
    hours: int = Query(default=1, ge=1, le=24)
):
    """Get traffic statistics from real captured packets"""
    buffer_list = list(packet_buffer)
    
    if not buffer_list:
        return {
            "timeRange": f"Last {hours} hour(s)",
            "totalPackets": 0,
            "totalBytes": 0,
            "protocolDistribution": {},
            "threatDistribution": {},
            "topSources": [],
            "topDestinations": []
        }
    
    # Calculate statistics from real data
    protocols = {}
    threats = {}
    sources = {}
    destinations = {}
    total_bytes = 0
    
    for packet in buffer_list:
        # Protocol distribution
        proto = packet.get("protocol", "unknown")
        protocols[proto] = protocols.get(proto, 0) + 1
        
        # Threat distribution
        threat = packet.get("threatLevel", "normal")
        threats[threat] = threats.get(threat, 0) + 1
        
        # Source IPs
        src = packet.get("sourceIp", "unknown")
        sources[src] = sources.get(src, 0) + 1
        
        # Destination IPs
        dst = packet.get("destIp", "unknown")
        destinations[dst] = destinations.get(dst, 0) + 1
        
        # Total bytes
        total_bytes += packet.get("packetSize", 0)
    
    # Convert to percentages
    total_packets = len(buffer_list)
    protocol_dist = {k: round((v / total_packets) * 100, 2) for k, v in protocols.items()}
    threat_dist = {k: round((v / total_packets) * 100, 2) for k, v in threats.items()}
    
    # Top sources and destinations
    top_sources = sorted([{"ip": k, "packets": v} for k, v in sources.items()], 
                        key=lambda x: x["packets"], reverse=True)[:5]
    top_dests = sorted([{"ip": k, "packets": v} for k, v in destinations.items()], 
                       key=lambda x: x["packets"], reverse=True)[:5]
    
    return {
        "timeRange": f"Last {hours} hour(s)",
        "totalPackets": total_packets,
        "totalBytes": total_bytes,
        "protocolDistribution": protocol_dist,
        "threatDistribution": threat_dist,
        "topSources": top_sources,
        "topDestinations": top_dests
    }

@router.post("/capture/start")
async def start_traffic_capture(
    background_tasks: BackgroundTasks,
    interface: Optional[str] = Query(default=None, description="Network interface GUID to capture (None = all)"),
    db: Session = Depends(get_db)
):
    """Start capturing network traffic from selected interface or ALL interfaces"""
    global capture_active, capture_thread, selected_interface, db_session
    
    if capture_active:
        return {
            "status": "already_running",
            "message": "Packet capture is already running",
        }
    
    # Set selected interface and database session
    selected_interface = interface
    db_session = db  # Store DB session for creating alerts
    
    # Get friendly interface list for response
    friendly_interfaces = []
    if hasattr(conf, 'ifaces'):
        for iface_name, iface_obj in conf.ifaces.items():
            description = getattr(iface_obj, 'description', iface_name)
            network_name = getattr(iface_obj, 'network_name', '')
            friendly_name = network_name if network_name else description
            friendly_interfaces.append({
                "guid": iface_name,
                "name": friendly_name
            })
    
    # Start capture in background thread
    capture_thread = threading.Thread(target=start_packet_capture, daemon=True)
    capture_thread.start()
    
    return {
        "status": "started",
        "message": f"Real-time packet capture started on {interface if interface else 'ALL'} network interface(s)",
        "interface": interface if interface else "ALL",
        "availableInterfaces": friendly_interfaces,
        "note": "Requires Administrator privileges on Windows"
    }

@router.post("/capture/stop")
async def stop_traffic_capture():
    """Stop capturing network traffic"""
    global capture_active
    
    if not capture_active:
        return {
            "status": "not_running",
            "message": "Packet capture is not running",
        }
    
    capture_active = False
    packets_captured = len(packet_buffer)
    
    return {
        "status": "stopped",
        "message": "Network traffic capture stopped",
        "packetsCaptured": packets_captured,
    }

@router.get("/interfaces")
def get_available_interfaces():
    """Get list of available network interfaces (Windows-compatible)"""
    try:
        interfaces = []
        for iface_name, iface_obj in conf.ifaces.items():
            # Convert NetworkInterface object to string for interface name
            if hasattr(iface_obj, 'name'):
                display_name = getattr(iface_obj, 'description', iface_name)
            else:
                display_name = str(iface_obj)
            
            interfaces.append({
                "name": iface_name,
                "description": display_name
            })
        return {
            "interfaces": interfaces,
            "current": selected_interface
        }
    except Exception as e:
        logger.error(f"Error getting interfaces: {e}")
        return {"error": str(e), "interfaces": []}


@router.post("/ml/toggle")
def toggle_ml_detection(enabled: bool = Query(...)):
    """Enable or disable ML-based detection"""
    global ml_detection_enabled
    ml_detection_enabled = enabled
    
    if enabled:
        ml_detector.enable()
    else:
        ml_detector.disable()
    
    return {
        "ml_enabled": ml_detection_enabled,
        "status": "ML detection enabled" if enabled else "Using heuristic detection only"
    }


@router.get("/ml/status")
def get_ml_status():
    """Get current ML detection status"""
    return {
        "ml_enabled": ml_detection_enabled,
        "model_available": ml_detector.enabled,
        "status": "operational" if ml_detection_enabled and ml_detector.enabled else "disabled"
    }


@router.get("/interfaces")
async def get_network_interfaces():
    """Get list of all available network interfaces with friendly names"""
    try:
        # Get interface list from scapy
        interfaces = []
        
        # On Windows, get friendly names from scapy's interface database
        if hasattr(conf, 'ifaces'):
            for iface_name, iface_obj in conf.ifaces.items():
                # Get friendly description
                description = getattr(iface_obj, 'description', iface_name)
                network_name = getattr(iface_obj, 'network_name', '')
                
                # Create friendly display name
                if network_name and network_name != iface_name:
                    friendly_name = f"{network_name}"
                elif description and description != iface_name:
                    friendly_name = description
                else:
                    friendly_name = iface_name
                
                # Clean up the name
                if len(friendly_name) > 50:
                    friendly_name = friendly_name[:47] + "..."
                
                interfaces.append({
                    "name": iface_name,
                    "description": friendly_name,
                    "guid": iface_name
                })
        else:
            # Fallback for non-Windows or older scapy versions
            iface_list = get_if_list()
            for iface in iface_list:
                interfaces.append({
                    "name": iface,
                    "description": iface,
                    "guid": iface
                })
        
        return {
            "interfaces": interfaces,
            "count": len(interfaces),
            "captureActive": capture_active,
            "bufferedPackets": len(packet_buffer)
        }
    except Exception as e:
        logger.error(f"Error getting interfaces: {e}")
        return {
            "error": str(e),
            "interfaces": [],
            "count": 0,
            "captureActive": False,
            "bufferedPackets": 0
        }
