"""Sensors API routes"""
from fastapi import APIRouter

router = APIRouter()

@router.get("")
async def list_sensors():
    """List all sensors"""
    return {"items": [], "total": 0}

@router.get("/{sensor_id}")
async def get_sensor(sensor_id: str):
    """Get sensor by ID"""
    return {"id": sensor_id, "status": "active"}
