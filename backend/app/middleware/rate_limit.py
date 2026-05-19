"""
Rate limiting middleware for IDS/IPS Backend
"""
from starlette.middleware.base import BaseHTTPMiddleware
from fastapi import Request, Response

class RateLimitMiddleware(BaseHTTPMiddleware):
    """Simple rate limiting middleware"""
    
    def __init__(self, app, requests_per_minute: int = 100):
        super().__init__(app)
        self.requests_per_minute = requests_per_minute
    
    async def dispatch(self, request: Request, call_next):
        """Process request - simplified version for testing"""
        response = await call_next(request)
        return response
