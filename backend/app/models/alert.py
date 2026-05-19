from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, ForeignKey
from sqlalchemy.sql import func
from app.database import Base

class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    sensor_id = Column(String(100), index=True, nullable=False)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    attack_type = Column(String(100), index=True)
    severity = Column(String(20), index=True)  # critical, high, medium, low
    confidence = Column(Float, nullable=False)
    
    # Network flow details
    source_ip = Column(String(45))  # IPv6 support
    dest_ip = Column(String(45))
    source_port = Column(Integer)
    dest_port = Column(Integer)
    protocol = Column(String(20))
    
    # ML details
    features = Column(JSON)  # Store feature vector as JSON
    model_used = Column(String(100))
    
    # Metadata
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    def __repr__(self):
        return f"<Alert(id={self.id}, type={self.attack_type}, severity={self.severity})>"
