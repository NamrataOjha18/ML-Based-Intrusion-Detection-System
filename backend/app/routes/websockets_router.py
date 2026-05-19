"""WebSocket routes"""
from fastapi import APIRouter, WebSocket

router = APIRouter()

@router.websocket("/alerts")
async def websocket_alerts(websocket: WebSocket):
    """WebSocket endpoint for real-time alerts"""
    await websocket.accept()
    await websocket.send_json({"type": "connected"})
    await websocket.close()
