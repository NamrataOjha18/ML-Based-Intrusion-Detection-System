"""Admin API routes"""
from fastapi import APIRouter

router = APIRouter()

@router.get("/stats")
async def admin_stats():
    """Get system statistics"""
    return {"users": 0, "alerts": 3, "sensors": 0}
