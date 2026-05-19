from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional, Dict, Any, List

class AlertBase(BaseModel):
    sensor_id: str
    attack_type: Optional[str] = None
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    confidence: float = Field(..., ge=0.0, le=1.0)
    source_ip: Optional[str] = None
    dest_ip: Optional[str] = None
    source_port: Optional[int] = None
    dest_port: Optional[int] = None
    protocol: Optional[str] = None
    features: Optional[Dict[str, Any]] = None
    model_used: Optional[str] = None

class AlertCreate(AlertBase):
    pass

class AlertResponse(AlertBase):
    id: int
    timestamp: datetime
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True

class AlertListResponse(BaseModel):
    alerts: List[AlertResponse]
    total: int
    skip: int
    limit: int
