from pydantic import BaseModel
from datetime import datetime
from typing import Optional, Dict, Any

class SensorBase(BaseModel):
    sensor_id: str
    name: str
    location: Optional[str] = None
    config: Optional[Dict[str, Any]] = None

class SensorCreate(SensorBase):
    pass

class SensorResponse(SensorBase):
    id: int
    status: str
    last_heartbeat: Optional[datetime] = None
    created_at: datetime
    updated_at: Optional[datetime] = None

    class Config:
        from_attributes = True
