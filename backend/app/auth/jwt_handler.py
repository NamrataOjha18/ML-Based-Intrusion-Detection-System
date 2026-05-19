"""
JWT Authentication handler for IDS/IPS Backend
"""
from fastapi import HTTPException, Security, Depends
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from typing import Optional

security = HTTPBearer(auto_error=False)

async def get_current_user(credentials: Optional[HTTPAuthorizationCredentials] = Security(security)):
    """
    Get current authenticated user from JWT token
    For testing: returns a mock user if no token provided
    """
    if credentials is None:
        # For local testing without authentication
        return {"username": "test_user", "email": "test@example.com", "id": 1}
    
    # In production, validate JWT token here
    return {"username": "authenticated_user", "email": "user@example.com", "id": 1}
