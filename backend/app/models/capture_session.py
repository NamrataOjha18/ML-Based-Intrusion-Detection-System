from sqlalchemy import Column, String, Integer, DateTime, Boolean, JSON, Text
from sqlalchemy.sql import func
from app.database import Base


class CaptureSession(Base):
    """Model for traffic capture sessions"""
    __tablename__ = "capture_sessions"

    id = Column(String, primary_key=True, index=True)
    name = Column(String, nullable=False)
    description = Column(Text, nullable=True)
    interface = Column(String, nullable=True)  # Network interface GUID
    interface_name = Column(String, nullable=True)  # Friendly interface name
    started_at = Column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    stopped_at = Column(DateTime(timezone=True), nullable=True)
    is_active = Column(Boolean, default=False)
    ml_enabled = Column(Boolean, default=True)
    total_packets = Column(Integer, default=0)
    total_bytes = Column(Integer, default=0)
    threat_count = Column(Integer, default=0)
    filters = Column(JSON, nullable=True)  # Capture filters
    statistics = Column(JSON, nullable=True)  # Session statistics
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), server_default=func.now(), onupdate=func.now())


class CapturedPacket(Base):
    """Model for individual captured packets with persistence"""
    __tablename__ = "captured_packets"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    session_id = Column(String, nullable=False, index=True)  # Links to CaptureSession
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    source_ip = Column(String, nullable=False, index=True)
    source_port = Column(Integer, nullable=False)
    dest_ip = Column(String, nullable=False, index=True)
    dest_port = Column(Integer, nullable=False)
    protocol = Column(String, nullable=False, index=True)
    packet_size = Column(Integer, nullable=False)
    threat_level = Column(String, nullable=False, index=True)  # normal, low, medium, high, critical
    attack_type = Column(String, nullable=True)
    confidence = Column(Integer, nullable=True)  # Stored as percentage (0-100)
    tcp_flags = Column(String, nullable=True)
    interface = Column(String, nullable=True)
    raw_data = Column(JSON, nullable=True)  # Additional packet metadata
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    def to_dict(self):
        """Convert packet to dictionary for API response"""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "sourceIp": self.source_ip,
            "sourcePort": self.source_port,
            "destIp": self.dest_ip,
            "destPort": self.dest_port,
            "protocol": self.protocol,
            "packetSize": self.packet_size,
            "threatLevel": self.threat_level,
            "attackType": self.attack_type,
            "confidence": self.confidence / 100 if self.confidence else None,
            "interface": self.interface,
        }
