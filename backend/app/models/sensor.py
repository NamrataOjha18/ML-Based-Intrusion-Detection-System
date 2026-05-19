from sqlalchemy import Column, Integer, String, DateTime, JSON, Boolean
from sqlalchemy.sql import func
from app.database import Base

class Sensor(Base):
    __tablename__ = "sensors"

    id = Column(Integer, primary_key=True, index=True)
    sensor_id = Column(String(100), unique=True, index=True, nullable=False)
    name = Column(String(200), nullable=False)
    location = Column(String(200))
    status = Column(String(20), default="active")  # active, inactive, error
    last_heartbeat = Column(DateTime(timezone=True))
    config = Column(JSON)  # Sensor configuration
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    def __repr__(self):
        return f"<Sensor(id={self.sensor_id}, name={self.name}, status={self.status})>"
