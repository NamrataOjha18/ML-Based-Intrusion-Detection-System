from fastapi import APIRouter, Depends, Query, BackgroundTasks, HTTPException
from fastapi.responses import StreamingResponse
from typing import List, Optional, Dict
from datetime import datetime, timedelta
from collections import deque, defaultdict
from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list, conf
from pydantic import BaseModel
from sqlalchemy.orm import Session
from sqlalchemy import desc, and_
import threading
import logging
import time
import uuid
import json
import io
import csv

from app.database import get_db
from app.models import Alert
from app.models.capture_session import CaptureSession, CapturedPacket
from app.services.ml_detector import ml_detector

logger = logging.getLogger(__name__)

router = APIRouter()

# ============================================================================
# Pydantic Models
# ============================================================================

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

class SessionCreate(BaseModel):
    name: str
    description: Optional[str] = None
    interface: Optional[str] = None
    ml_enabled: bool = True

class SessionResponse(BaseModel):
    id: str
    name: str
    description: Optional[str]
    interface: Optional[str]
    interface_name: Optional[str]
    started_at: datetime
    stopped_at: Optional[datetime]
    is_active: bool
    ml_enabled: bool
    total_packets: int
    total_bytes: int
    threat_count: int
    statistics: Optional[Dict]

    class Config:
        from_attributes = True

# ============================================================================
# Global State Management (with persistence fallback)
# ============================================================================

packet_buffer = deque(maxlen=100000)  # In-memory buffer for real-time display
packet_counter = 0
capture_active = False
capture_thread = None
selected_interface = None
ml_detection_enabled = True
current_session_id = None  # Current active session
db_session_global = None  # Global DB session for packet capture thread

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

# ============================================================================
# Threat Detection Functions
# ============================================================================

def create_alert_from_threat(packet_data, threat_level, attack_type, confidence):
    """Create an alert in the database for detected threats"""
    global db_session_global
    
    if not db_session_global or threat_level == "normal":
        return
    
    try:
        from app.models.alert import Alert
        
        severity_map = {
            "low": "low",
            "medium": "medium",
            "high": "high",
            "critical": "critical"
        }
        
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
                "interface": packet_data.get("interface", "unknown"),
                "session_id": current_session_id
            },
            model_used="Real-time Heuristic Detection"
        )
        
        db_session_global.add(alert)
        db_session_global.commit()
        logger.info(f"[ALERT] Created alert for {attack_type} from {packet_data.get('sourceIp')}")
        
    except Exception as e:
        logger.error(f"Error creating alert: {e}")
        if db_session_global:
            db_session_global.rollback()


def detect_nmap_scan(src_ip, dst_port, tcp_flags, packet_size, protocol):
    """Advanced Nmap scan detection"""
    global scan_tracker
    
    if protocol != "TCP":
        return None, None, None
    
    tracker = scan_tracker[src_ip]
    current_time = time.time()
    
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
    
    time_window = current_time - tracker['first_seen']
    port_count = len(tracker['ports'])
    
    # SYN Scan
    if tcp_flags == 'S':
        tracker['syn_count'] += 1
        if tracker['syn_count'] > 5 and port_count > 3:
            scan_type = "Nmap SYN Scan (Stealth)"
            threat_level = "high"
            confidence = min(0.9, 0.7 + (port_count / 100))
    
    # FIN Scan
    elif tcp_flags == 'F':
        tracker['fin_count'] += 1
        if tracker['fin_count'] > 3:
            scan_type = "Nmap FIN Scan"
            threat_level = "high"
            confidence = 0.85
    
    # NULL Scan
    elif tcp_flags == '':
        tracker['null_count'] += 1
        if tracker['null_count'] > 3:
            scan_type = "Nmap NULL Scan"
            threat_level = "high"
            confidence = 0.88
    
    # XMAS Scan
    elif 'F' in tcp_flags and 'P' in tcp_flags and 'U' in tcp_flags:
        tracker['xmas_count'] += 1
        if tracker['xmas_count'] > 3:
            scan_type = "Nmap XMAS Scan"
            threat_level = "critical"
            confidence = 0.92
    
    # ACK Scan
    elif tcp_flags == 'A':
        tracker['ack_count'] += 1
        if tracker['ack_count'] > 5 and port_count > 3:
            scan_type = "Nmap ACK Scan (Firewall Evasion)"
            threat_level = "high"
            confidence = 0.87
    
    # Port sweep detection
    if port_count > 10 and time_window < 10:
        if not scan_type:
            scan_type = "Port Sweep"
        threat_level = "high"
        confidence = max(confidence, min(0.95, 0.75 + (port_count / 50)))
    
    # Sequential port scanning pattern
    if port_count > 5:
        sorted_ports = sorted(list(tracker['ports']))
        sequential = sum(1 for i in range(len(sorted_ports)-1) if sorted_ports[i+1] - sorted_ports[i] <= 5)
        if sequential > port_count * 0.6:
            if not scan_type:
                scan_type = "Sequential Port Scan"
            threat_level = "high"
            confidence = max(confidence, 0.82)
    
    # Small packet size pattern
    if len(tracker['packet_sizes']) > 5:
        avg_size = sum(tracker['packet_sizes']) / len(tracker['packet_sizes'])
        if avg_size < 100:
            confidence = min(1.0, confidence + 0.1)
    
    return threat_level, scan_type, confidence


def analyze_threat(packet_data):
    """Analyze packet for threats with ML and heuristics"""
    global ml_detection_enabled
    
    # Try ML detection first
    if ml_detection_enabled:
        ml_threat, ml_attack_type, ml_confidence = ml_detector.predict(packet_data)
        if ml_threat and ml_threat != "normal":
            logger.debug(f"ML detected: {ml_attack_type} (confidence: {ml_confidence:.2f})")
            return ml_threat, f"ML: {ml_attack_type}", ml_confidence
    
    # Fallback to heuristic detection
    threat_level = "normal"
    attack_type = None
    confidence = None
    
    protocol = packet_data.get("protocol", "")
    src_ip = packet_data.get("sourceIp", "")
    dst_port = packet_data.get("destPort", 0)
    packet_size = packet_data.get("packetSize", 0)
    tcp_flags = packet_data.get("tcp_flags", "")
    
    # Nmap detection
    scan_threat, scan_type, scan_confidence = detect_nmap_scan(
        src_ip, dst_port, tcp_flags, packet_size, protocol
    )
    if scan_type:
        return scan_threat, scan_type, scan_confidence
    
    # Other heuristics
    suspicious_ports = [3389, 445, 135, 139, 1433, 3306, 5432]
    if dst_port in suspicious_ports:
        threat_level = "low"
        attack_type = "Suspicious Port Access"
        confidence = 0.65
    
    if packet_size > 10000:
        threat_level = "high"
        attack_type = "Potential DDoS"
        confidence = 0.80
    
    if dst_port == 22 and protocol == "TCP":
        threat_level = "medium"
        attack_type = "SSH Connection"
        confidence = 0.70
    
    if dst_port in [1433, 3306, 5432]:
        threat_level = "high"
        attack_type = "Database Access Attempt"
        confidence = 0.85
    
    return threat_level, attack_type, confidence

# ============================================================================
# Packet Capture with Persistence
# ============================================================================

def save_packet_to_db(packet_data):
    """Save captured packet to database for persistence"""
    global db_session_global, current_session_id
    
    if not db_session_global or not current_session_id:
        return
    
    try:
        captured_packet = CapturedPacket(
            session_id=current_session_id,
            timestamp=packet_data.get("timestamp"),
            source_ip=packet_data.get("sourceIp"),
            source_port=packet_data.get("sourcePort"),
            dest_ip=packet_data.get("destIp"),
            dest_port=packet_data.get("destPort"),
            protocol=packet_data.get("protocol"),
            packet_size=packet_data.get("packetSize"),
            threat_level=packet_data.get("threatLevel", "normal"),
            attack_type=packet_data.get("attackType"),
            confidence=int(packet_data.get("confidence", 0) * 100) if packet_data.get("confidence") else None,
            tcp_flags=packet_data.get("tcp_flags"),
            interface=packet_data.get("interface")
        )
        
        db_session_global.add(captured_packet)
        
        # Batch commit every 100 packets for performance
        if packet_counter % 100 == 0:
            db_session_global.commit()
            
            # Update session statistics
            session = db_session_global.query(CaptureSession).filter(
                CaptureSession.id == current_session_id
            ).first()
            if session:
                session.total_packets = packet_counter
                session.updated_at = datetime.utcnow()
                db_session_global.commit()
        
    except Exception as e:
        logger.error(f"Error saving packet to DB: {e}")
        if db_session_global:
            db_session_global.rollback()


def packet_callback(packet):
    """Callback function for each captured packet"""
    global packet_counter
    
    try:
        if IP in packet:
            packet_counter += 1
            
            src_ip = packet[IP].src
            dst_ip = packet[IP].dst
            packet_size = len(packet)
            protocol = "IP"
            src_port = 0
            dst_port = 0
            tcp_flags = ""
            
            if TCP in packet:
                protocol = "TCP"
                src_port = packet[TCP].sport
                dst_port = packet[TCP].dport
                
                flags = packet[TCP].flags
                if flags & 0x02: tcp_flags += 'S'
                if flags & 0x10: tcp_flags += 'A'
                if flags & 0x01: tcp_flags += 'F'
                if flags & 0x04: tcp_flags += 'R'
                if flags & 0x08: tcp_flags += 'P'
                if flags & 0x20: tcp_flags += 'U'
                
                if dst_port == 80: protocol = "HTTP"
                elif dst_port == 443: protocol = "HTTPS"
                elif dst_port == 22: protocol = "SSH"
                elif dst_port == 21: protocol = "FTP"
                elif dst_port in [25, 587]: protocol = "SMTP"
                    
            elif UDP in packet:
                protocol = "UDP"
                src_port = packet[UDP].sport
                dst_port = packet[UDP].dport
                
                if dst_port == 53 or src_port == 53: protocol = "DNS"
                elif dst_port in [67, 68]: protocol = "DHCP"
                    
            elif ICMP in packet:
                protocol = "ICMP"
            
            # Get interface name
            interface_name = "unknown"
            if hasattr(packet, 'sniffed_on'):
                iface = packet.sniffed_on
                if hasattr(iface, 'name'):
                    interface_name = str(iface.name)
                elif hasattr(iface, 'description'):
                    interface_name = str(iface.description)
                else:
                    interface_name = str(iface)
            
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
            
            # Create alert if threat detected
            if threat_level in ["medium", "high", "critical"]:
                create_alert_from_threat(packet_data, threat_level, attack_type, confidence)
            
            # Add to in-memory buffer
            packet_buffer.append(packet_data)
            
            # Save to database for persistence
            save_packet_to_db(packet_data)
            
    except Exception as e:
        logger.error(f"Error processing packet: {e}")


def start_packet_capture():
    """Start capturing packets"""
    global capture_active, selected_interface
    
    try:
        interfaces = get_if_list()
        
        if selected_interface and selected_interface in interfaces:
            logger.info(f"[CAPTURE] Starting packet capture on: {selected_interface}")
            iface = selected_interface
        else:
            logger.info("[CAPTURE] Starting packet capture on ALL interfaces")
            logger.info(f"[INFO] Available interfaces: {interfaces}")
            iface = None
        
        capture_active = True
        
        # Capture in a loop with timeout to check stop condition periodically
        while capture_active:
            try:
                if iface:
                    sniff(iface=iface, prn=packet_callback, store=False, 
                          timeout=1, stop_filter=lambda x: not capture_active)
                else:
                    sniff(prn=packet_callback, store=False, 
                          timeout=1, stop_filter=lambda x: not capture_active)
            except Exception as e:
                if capture_active:  # Only log if still supposed to be capturing
                    logger.debug(f"Sniff timeout or error: {e}")
        
        logger.info("[CAPTURE] Packet capture stopped")
        
    except PermissionError:
        logger.error("[ERROR] Permission denied! Run as Administrator")
        capture_active = False
    except Exception as e:
        logger.error(f"[ERROR] Error in packet capture: {e}")
        capture_active = False

# ============================================================================
# Session Management Endpoints
# ============================================================================

@router.post("/sessions", response_model=SessionResponse)
async def create_capture_session(
    session_data: SessionCreate,
    db: Session = Depends(get_db)
):
    """Create a new capture session"""
    try:
        # Get friendly interface name
        interface_name = session_data.interface
        if session_data.interface and hasattr(conf, 'ifaces'):
            for iface_name, iface_obj in conf.ifaces.items():
                if iface_name == session_data.interface:
                    interface_name = getattr(iface_obj, 'description', session_data.interface)
                    break
        
        session = CaptureSession(
            id=str(uuid.uuid4()),
            name=session_data.name,
            description=session_data.description,
            interface=session_data.interface,
            interface_name=interface_name,
            ml_enabled=session_data.ml_enabled,
            is_active=False
        )
        
        db.add(session)
        db.commit()
        db.refresh(session)
        
        logger.info(f"[SESSION] Created new capture session: {session.id}")
        return session
        
    except Exception as e:
        logger.error(f"Error creating session: {e}")
        db.rollback()
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/sessions", response_model=List[SessionResponse])
async def list_capture_sessions(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    db: Session = Depends(get_db)
):
    """List all capture sessions"""
    sessions = db.query(CaptureSession).order_by(
        desc(CaptureSession.created_at)
    ).offset(skip).limit(limit).all()
    return sessions


@router.get("/sessions/{session_id}", response_model=SessionResponse)
async def get_capture_session(
    session_id: str,
    db: Session = Depends(get_db)
):
    """Get specific capture session details"""
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@router.get("/sessions/{session_id}/packets", response_model=List[TrafficPacket])
async def get_session_packets(
    session_id: str,
    skip: int = Query(0, ge=0),
    limit: int = Query(1000, ge=1, le=10000),
    threat_level: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    """Get packets from a specific capture session"""
    query = db.query(CapturedPacket).filter(CapturedPacket.session_id == session_id)
    
    if threat_level:
        query = query.filter(CapturedPacket.threat_level == threat_level)
    
    packets = query.order_by(desc(CapturedPacket.timestamp)).offset(skip).limit(limit).all()
    return [pkt.to_dict() for pkt in packets]


@router.delete("/sessions/{session_id}")
async def delete_capture_session(
    session_id: str,
    db: Session = Depends(get_db)
):
    """Delete a capture session and its packets"""
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    # Delete all packets in this session
    db.query(CapturedPacket).filter(CapturedPacket.session_id == session_id).delete()
    
    # Delete session
    db.delete(session)
    db.commit()
    
    logger.info(f"[SESSION] Deleted session: {session_id}")
    return {"status": "deleted", "session_id": session_id}

# ============================================================================
# Traffic Capture Endpoints (with session support)
# ============================================================================

@router.post("/capture/start")
async def start_traffic_capture(
    background_tasks: BackgroundTasks,
    session_id: Optional[str] = Query(None, description="Existing session ID to resume"),
    session_name: Optional[str] = Query(None, description="New session name"),
    interface: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    """Start capturing network traffic (with session persistence)"""
    global capture_active, capture_thread, selected_interface, db_session_global
    global current_session_id, ml_detection_enabled, packet_counter
    
    if capture_active:
        return {"status": "already_running", "message": "Capture already running"}
    
    # Create or resume session
    if session_id:
        session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
        if not session:
            raise HTTPException(status_code=404, detail="Session not found")
        session.is_active = True
        packet_counter = session.total_packets  # Resume counter
    else:
        if not session_name:
            session_name = f"Capture_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        interface_name = interface
        if interface and hasattr(conf, 'ifaces'):
            for iface_name, iface_obj in conf.ifaces.items():
                if iface_name == interface:
                    interface_name = getattr(iface_obj, 'description', interface)
                    break
        
        session = CaptureSession(
            id=str(uuid.uuid4()),
            name=session_name,
            interface=interface,
            interface_name=interface_name,
            ml_enabled=ml_detection_enabled,
            is_active=True
        )
        db.add(session)
        packet_counter = 0
    
    db.commit()
    db.refresh(session)
    
    current_session_id = session.id
    selected_interface = interface
    db_session_global = db
    
    # Start capture thread
    capture_thread = threading.Thread(target=start_packet_capture, daemon=True)
    capture_thread.start()
    
    logger.info(f"[CAPTURE] Started capture for session: {session.id}")
    
    return {
        "status": "started",
        "message": "Traffic capture started",
        "session_id": session.id,
        "session_name": session.name,
        "interface": interface or "ALL"
    }


@router.post("/capture/stop")
async def stop_traffic_capture(db: Session = Depends(get_db)):
    """Stop capturing network traffic"""
    global capture_active, current_session_id, db_session_global
    
    if not capture_active:
        return {"status": "not_running", "message": "Capture not running"}
    
    capture_active = False
    
    # Update session
    if current_session_id:
        session = db.query(CaptureSession).filter(
            CaptureSession.id == current_session_id
        ).first()
        if session:
            session.is_active = False
            session.stopped_at = datetime.utcnow()
            session.total_packets = packet_counter
            session.total_bytes = sum(p.get("packetSize", 0) for p in packet_buffer)
            db.commit()
    
    packets_captured = len(packet_buffer)
    
    # Commit any remaining packets
    if db_session_global:
        try:
            db_session_global.commit()
        except:
            pass
    
    logger.info(f"[CAPTURE] Stopped capture. Session: {current_session_id}")
    
    return {
        "status": "stopped",
        "message": "Traffic capture stopped",
        "session_id": current_session_id,
        "packets_captured": packets_captured
    }


@router.get("/live/stream", response_model=List[TrafficPacket])
async def get_live_traffic_stream(
    limit: int = Query(100, ge=1, le=10000),
    session_id: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    """Get live traffic stream (from buffer or database)"""
    # If session_id provided, load from database
    if session_id:
        packets = db.query(CapturedPacket).filter(
            CapturedPacket.session_id == session_id
        ).order_by(desc(CapturedPacket.timestamp)).limit(limit).all()
        return [pkt.to_dict() for pkt in packets]
    
    # Otherwise, return from live buffer
    buffer_list = list(packet_buffer)
    if len(buffer_list) > 0:
        packets = buffer_list[-limit:] if len(buffer_list) >= limit else buffer_list
        return packets
    
    return []


@router.get("/capture/status")
async def get_capture_status(db: Session = Depends(get_db)):
    """Get current capture status"""
    return {
        "capture_active": capture_active,
        "session_id": current_session_id,
        "ml_enabled": ml_detection_enabled,
        "interface": selected_interface,
        "packets_in_buffer": len(packet_buffer),
        "total_packets": packet_counter
    }


@router.get("/interfaces")
async def get_network_interfaces():
    """Get list of available network interfaces"""
    try:
        interfaces = []
        
        if hasattr(conf, 'ifaces'):
            for iface_name, iface_obj in conf.ifaces.items():
                description = getattr(iface_obj, 'description', iface_name)
                network_name = getattr(iface_obj, 'network_name', '')
                
                friendly_name = network_name if network_name and network_name != iface_name else description
                if len(friendly_name) > 50:
                    friendly_name = friendly_name[:47] + "..."
                
                interfaces.append({
                    "name": iface_name,
                    "description": friendly_name,
                    "guid": iface_name
                })
        else:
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
        return {"error": str(e), "interfaces": [], "count": 0}


@router.post("/ml/toggle")
async def toggle_ml_detection(enabled: bool = Query(...)):
    """Toggle ML detection"""
    global ml_detection_enabled
    ml_detection_enabled = enabled
    
    if enabled:
        ml_detector.enable()
    else:
        ml_detector.disable()
    
    return {
        "ml_enabled": ml_detection_enabled,
        "status": "ML detection enabled" if enabled else "Heuristic only"
    }


@router.get("/ml/status")
async def get_ml_status():
    """Get ML detection status"""
    return {
        "ml_enabled": ml_detection_enabled,
        "model_available": ml_detector.enabled,
        "status": "operational" if ml_detection_enabled and ml_detector.enabled else "disabled"
    }

# ============================================================================
# Export/Import Functionality
# ============================================================================

@router.get("/sessions/{session_id}/export/csv")
async def export_session_csv(
    session_id: str,
    db: Session = Depends(get_db)
):
    """Export session packets as CSV"""
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    packets = db.query(CapturedPacket).filter(
        CapturedPacket.session_id == session_id
    ).order_by(CapturedPacket.timestamp).all()
    
    # Create CSV
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Header
    writer.writerow([
        'Timestamp', 'Source IP', 'Source Port', 'Dest IP', 'Dest Port',
        'Protocol', 'Size', 'Threat Level', 'Attack Type', 'Confidence', 'Interface'
    ])
    
    # Data
    for pkt in packets:
        writer.writerow([
            pkt.timestamp.isoformat(),
            pkt.source_ip,
            pkt.source_port,
            pkt.dest_ip,
            pkt.dest_port,
            pkt.protocol,
            pkt.packet_size,
            pkt.threat_level,
            pkt.attack_type or '',
            pkt.confidence or '',
            pkt.interface or ''
        ])
    
    output.seek(0)
    
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={
            "Content-Disposition": f"attachment; filename=capture_{session.name}_{session_id[:8]}.csv"
        }
    )


@router.get("/sessions/{session_id}/export/json")
async def export_session_json(
    session_id: str,
    db: Session = Depends(get_db)
):
    """Export session packets as JSON"""
    session = db.query(CaptureSession).filter(CaptureSession.id == session_id).first()
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    
    packets = db.query(CapturedPacket).filter(
        CapturedPacket.session_id == session_id
    ).order_by(CapturedPacket.timestamp).all()
    
    export_data = {
        "session": {
            "id": session.id,
            "name": session.name,
            "description": session.description,
            "started_at": session.started_at.isoformat(),
            "stopped_at": session.stopped_at.isoformat() if session.stopped_at else None,
            "total_packets": session.total_packets,
            "interface": session.interface_name
        },
        "packets": [pkt.to_dict() for pkt in packets]
    }
    
    json_str = json.dumps(export_data, indent=2, default=str)
    
    return StreamingResponse(
        iter([json_str]),
        media_type="application/json",
        headers={
            "Content-Disposition": f"attachment; filename=capture_{session.name}_{session_id[:8]}.json"
        }
    )


@router.get("/statistics")
async def get_traffic_statistics(
    session_id: Optional[str] = Query(None),
    db: Session = Depends(get_db)
):
    """Get traffic statistics (from session or live buffer)"""
    packets = []
    
    if session_id:
        # Load from database
        db_packets = db.query(CapturedPacket).filter(
            CapturedPacket.session_id == session_id
        ).all()
        packets = [pkt.to_dict() for pkt in db_packets]
    else:
        # Use live buffer
        packets = list(packet_buffer)
    
    if not packets:
        return {
            "total_packets": 0,
            "total_bytes": 0,
            "protocol_distribution": {},
            "threat_distribution": {},
            "top_sources": [],
            "top_destinations": []
        }
    
    # Calculate statistics
    protocols = {}
    threats = {}
    sources = {}
    destinations = {}
    total_bytes = 0
    
    for pkt in packets:
        proto = pkt.get("protocol", "unknown")
        protocols[proto] = protocols.get(proto, 0) + 1
        
        threat = pkt.get("threatLevel", "normal")
        threats[threat] = threats.get(threat, 0) + 1
        
        src = pkt.get("sourceIp", "unknown")
        sources[src] = sources.get(src, 0) + 1
        
        dst = pkt.get("destIp", "unknown")
        destinations[dst] = destinations.get(dst, 0) + 1
        
        total_bytes += pkt.get("packetSize", 0)
    
    total_packets = len(packets)
    protocol_dist = {k: round((v / total_packets) * 100, 2) for k, v in protocols.items()}
    threat_dist = {k: round((v / total_packets) * 100, 2) for k, v in threats.items()}
    
    top_sources = sorted([{"ip": k, "packets": v} for k, v in sources.items()],
                        key=lambda x: x["packets"], reverse=True)[:5]
    top_dests = sorted([{"ip": k, "packets": v} for k, v in destinations.items()],
                       key=lambda x: x["packets"], reverse=True)[:5]
    
    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "protocol_distribution": protocol_dist,
        "threat_distribution": threat_dist,
        "top_sources": top_sources,
        "top_destinations": top_dests
    }
