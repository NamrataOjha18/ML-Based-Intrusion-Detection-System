"""
Threat Response API Routes
Handles attack detection, IP blocking, and threat response
"""

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime
from pydantic import BaseModel

from app.database import get_db
from app.services.attack_detector import AttackDetector, AttackType
from app.services.ip_blocker import IPBlocker, BlockAction, BlockDuration
import logging

logger = logging.getLogger(__name__)

router = APIRouter()

# Initialize services
attack_detector = AttackDetector()
ip_blocker = IPBlocker()


# ============================================================================
# Pydantic Models
# ============================================================================

class PacketData(BaseModel):
    """Packet data for analysis"""
    src_ip: str
    dst_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: str
    packet_size: int = 0
    tcp_flags: List[str] = []
    payload: str = ""
    timestamp: Optional[str] = None
    fragmented: bool = False
    fragment_offset: int = 0
    direction: str = "inbound"
    protocol_numeric: int = 0


class DetectionResult(BaseModel):
    """Attack detection result"""
    is_attack: bool
    attack_types: List[str]
    confidence: float
    src_ip: str
    timestamp: str
    severity: str
    recommendation: str


class BlockRequest(BaseModel):
    """Request to block an IP"""
    ip: str
    action: str = "block_bidirectional"
    duration: str = "TEMPORARY_1HOUR"
    reason: str = "Manual block"
    severity: str = "high"


class UnblockRequest(BaseModel):
    """Request to unblock an IP"""
    ip: str


class IPReputationResponse(BaseModel):
    """IP reputation information"""
    ip: str
    attack_score: float
    anomaly_count: int
    attack_types: List[str]
    should_block: bool
    last_seen: Optional[str]


class BlockedIPResponse(BaseModel):
    """Blocked IP information"""
    ip: str
    action: str
    duration: int
    timestamp: str
    expiry: Optional[str]
    reason: str
    severity: str


class StatsResponse(BaseModel):
    """System statistics"""
    total_blocks: int
    currently_blocked: int
    total_unblocks: int
    severity_high: int
    severity_critical: int


# ============================================================================
# Attack Detection Endpoints
# ============================================================================

@router.post("/detect", response_model=DetectionResult)
async def detect_attack(
    packet: PacketData,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Analyze packet and detect attacks
    """
    try:
        # Convert to dict
        packet_dict = packet.dict()
        
        # Detect attacks
        is_attack, attack_types, confidence = attack_detector.detect_attacks(packet_dict)
        
        # Determine severity
        severity = "low"
        if confidence > 0.95:
            severity = "critical"
        elif confidence > 0.85:
            severity = "high"
        elif confidence > 0.7:
            severity = "medium"
        
        # Generate recommendation
        recommendation = "Monitor"
        if is_attack:
            if severity in ["critical", "high"]:
                recommendation = "Block immediately"
                
                # Auto-block if enabled
                if ip_blocker.config.get('auto_block_enabled'):
                    should_block = attack_detector.should_block_ip(
                        packet.src_ip, 
                        threshold=ip_blocker.config.get('auto_block_threshold', 0.9)
                    )
                    
                    if should_block:
                        background_tasks.add_task(
                            auto_block_ip,
                            packet.src_ip,
                            attack_types,
                            severity
                        )
                        recommendation = "Auto-blocked"
            else:
                recommendation = "Investigate"
        
        result = DetectionResult(
            is_attack=is_attack,
            attack_types=[at.value for at in attack_types],
            confidence=confidence,
            src_ip=packet.src_ip,
            timestamp=packet.timestamp or datetime.now().isoformat(),
            severity=severity,
            recommendation=recommendation
        )
        
        logger.info(f"Detection: {packet.src_ip} - Attack: {is_attack} - Confidence: {confidence:.2f}")
        
        return result
    
    except Exception as e:
        logger.error(f"Detection error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/detect/batch")
async def detect_batch(
    packets: List[PacketData],
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db)
):
    """
    Analyze multiple packets in batch
    """
    results = []
    
    for packet in packets:
        try:
            result = await detect_attack(packet, background_tasks, db)
            results.append(result)
        except Exception as e:
            logger.error(f"Batch detection error for {packet.src_ip}: {str(e)}")
            continue
    
    return {
        "total": len(packets),
        "processed": len(results),
        "attacks_detected": sum(1 for r in results if r.is_attack),
        "results": results
    }


# ============================================================================
# IP Blocking Endpoints
# ============================================================================

@router.post("/block")
async def block_ip_endpoint(request: BlockRequest):
    """
    Block an IP address
    """
    try:
        action = BlockAction[request.action.upper()]
        duration = BlockDuration[request.duration.upper()]
        
        success = ip_blocker.block_ip(
            ip=request.ip,
            action=action,
            duration=duration,
            reason=request.reason,
            severity=request.severity
        )
        
        if success:
            return {
                "success": True,
                "message": f"IP {request.ip} blocked successfully",
                "ip": request.ip,
                "action": request.action,
                "duration": duration.value
            }
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Failed to block IP {request.ip}"
            )
    
    except KeyError as e:
        raise HTTPException(status_code=400, detail=f"Invalid action or duration: {str(e)}")
    except Exception as e:
        logger.error(f"Block IP error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/unblock")
async def unblock_ip_endpoint(request: UnblockRequest):
    """
    Unblock an IP address
    """
    try:
        success = ip_blocker.unblock_ip(request.ip)
        
        if success:
            return {
                "success": True,
                "message": f"IP {request.ip} unblocked successfully",
                "ip": request.ip
            }
        else:
            raise HTTPException(
                status_code=400,
                detail=f"Failed to unblock IP {request.ip} or IP not blocked"
            )
    
    except Exception as e:
        logger.error(f"Unblock IP error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/isolate/{ip}")
async def isolate_ip_endpoint(ip: str, vlan_id: Optional[int] = None):
    """
    Isolate an IP in quarantine network
    """
    try:
        success = ip_blocker.isolate_ip(ip, vlan_id)
        
        if success:
            return {
                "success": True,
                "message": f"IP {ip} isolated successfully",
                "ip": ip,
                "vlan_id": vlan_id
            }
        else:
            raise HTTPException(status_code=400, detail=f"Failed to isolate IP {ip}")
    
    except Exception as e:
        logger.error(f"Isolate IP error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/blocked", response_model=List[BlockedIPResponse])
async def get_blocked_ips():
    """
    Get all currently blocked IPs
    """
    try:
        blocked_ips = ip_blocker.get_blocked_ips()
        return blocked_ips
    
    except Exception as e:
        logger.error(f"Get blocked IPs error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/reputation/{ip}", response_model=IPReputationResponse)
async def get_ip_reputation(ip: str):
    """
    Get reputation score for an IP
    """
    try:
        reputation = attack_detector.get_ip_reputation(ip)
        should_block = attack_detector.should_block_ip(ip)
        
        return IPReputationResponse(
            ip=ip,
            attack_score=reputation['attack_score'],
            anomaly_count=reputation['anomaly_count'],
            attack_types=[at.value if hasattr(at, 'value') else str(at) for at in reputation['attack_types']],
            should_block=should_block,
            last_seen=reputation['last_seen'].isoformat() if reputation['last_seen'] else None
        )
    
    except Exception as e:
        logger.error(f"Get reputation error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/stats", response_model=StatsResponse)
async def get_threat_stats():
    """
    Get threat response statistics
    """
    try:
        stats = ip_blocker.get_stats()
        
        return StatsResponse(
            total_blocks=stats.get('total_blocks', 0),
            currently_blocked=stats.get('currently_blocked', 0),
            total_unblocks=stats.get('total_unblocks', 0),
            severity_high=stats.get('severity_high', 0),
            severity_critical=stats.get('severity_critical', 0)
        )
    
    except Exception as e:
        logger.error(f"Get stats error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/history")
async def get_block_history(limit: int = 100):
    """
    Get recent block history
    """
    try:
        history = ip_blocker.get_block_history(limit)
        return {
            "count": len(history),
            "history": history
        }
    
    except Exception as e:
        logger.error(f"Get history error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/whitelist/add")
async def add_to_whitelist(ip: str):
    """
    Add IP to whitelist
    """
    try:
        ip_blocker.add_to_whitelist(ip)
        return {
            "success": True,
            "message": f"IP {ip} added to whitelist"
        }
    
    except Exception as e:
        logger.error(f"Whitelist add error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/whitelist/remove")
async def remove_from_whitelist(ip: str):
    """
    Remove IP from whitelist
    """
    try:
        ip_blocker.remove_from_whitelist(ip)
        return {
            "success": True,
            "message": f"IP {ip} removed from whitelist"
        }
    
    except Exception as e:
        logger.error(f"Whitelist remove error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/maintenance/cleanup")
async def cleanup_expired_blocks():
    """
    Clean up expired blocks
    """
    try:
        ip_blocker.check_expired_blocks()
        return {
            "success": True,
            "message": "Expired blocks cleaned up"
        }
    
    except Exception as e:
        logger.error(f"Cleanup error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/maintenance/clear-all")
async def clear_all_blocks():
    """
    Clear all blocks (emergency)
    """
    try:
        ip_blocker.clear_all_blocks()
        return {
            "success": True,
            "message": "All blocks cleared",
            "warning": "This is an emergency action"
        }
    
    except Exception as e:
        logger.error(f"Clear all error: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))


# ============================================================================
# Attack Type Information
# ============================================================================

@router.get("/attack-types")
async def get_attack_types():
    """
    Get list of all detectable attack types
    """
    return {
        "count": len(AttackType),
        "categories": {
            "Layer 3/4 Attacks": [
                "SYN_FLOOD", "UDP_FLOOD", "ICMP_FLOOD", "ACK_FLOOD",
                "FIN_FLOOD", "RST_FLOOD", "FRAGMENTATION", "SMURF", "LAND", "TEARDROP"
            ],
            "Layer 7 Attacks": [
                "HTTP_FLOOD", "SLOWLORIS", "SLOW_POST", "RUDY",
                "DNS_AMPLIFICATION", "NTP_AMPLIFICATION", "MEMCACHED_AMPLIFICATION"
            ],
            "Reconnaissance": [
                "PORT_SCAN", "NETWORK_SCAN", "OS_FINGERPRINTING",
                "SERVICE_ENUMERATION", "BANNER_GRABBING", "VULN_SCAN"
            ],
            "Exploitation": [
                "BUFFER_OVERFLOW", "SQL_INJECTION", "XSS", "COMMAND_INJECTION",
                "CODE_INJECTION", "PATH_TRAVERSAL", "XXE", "SSRF"
            ],
            "Protocol Attacks": [
                "ARP_SPOOFING", "DNS_SPOOFING", "DHCP_STARVATION",
                "BGP_HIJACKING", "MITM", "SESSION_HIJACKING"
            ],
            "APT": [
                "APT_BEACON", "DATA_EXFILTRATION", "LATERAL_MOVEMENT",
                "PRIVILEGE_ESCALATION", "PERSISTENCE"
            ],
            "Malware": [
                "RANSOMWARE", "TROJAN", "BOTNET", "CRYPTOMINING", "WORM"
            ],
            "Zero-Day & Advanced": [
                "ZERO_DAY", "POLYMORPHIC", "TUNNELING", "STEGANOGRAPHY"
            ]
        },
        "total_types": len(AttackType)
    }


# ============================================================================
# Helper Functions
# ============================================================================

async def auto_block_ip(ip: str, attack_types: List[AttackType], severity: str):
    """
    Background task to auto-block malicious IP
    """
    try:
        attack_names = [at.value for at in attack_types]
        reason = f"Auto-blocked: {', '.join(attack_names[:3])}"
        
        duration = BlockDuration.TEMPORARY_1HOUR
        if severity == "critical":
            duration = BlockDuration.TEMPORARY_24HOUR
        
        ip_blocker.block_ip(
            ip=ip,
            action=BlockAction.BLOCK_BIDIRECTIONAL,
            duration=duration,
            reason=reason,
            severity=severity
        )
        
        logger.info(f"Auto-blocked {ip} - Severity: {severity}")
    
    except Exception as e:
        logger.error(f"Auto-block failed for {ip}: {str(e)}")
