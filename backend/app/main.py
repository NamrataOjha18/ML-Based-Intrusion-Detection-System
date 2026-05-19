# ============================================================================
# FastAPI Backend - Main Application for Local Docker Deployment
# ============================================================================

from fastapi import FastAPI, WebSocket, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from contextlib import asynccontextmanager
import uvicorn
import logging
from datetime import datetime

from app.config import settings
from app.database import engine, Base, get_db
from .routes import (
    alerts,
    sensors,
    models,
    rl_policies,
    fl_coordinator,
    admin,
    threat_response,
    online_learning,
    traffic,
    websockets_router,
)
from app.middleware.logging import setup_logging
from app.middleware.rate_limit import RateLimitMiddleware

# Setup logging
setup_logging()
logger = logging.getLogger(__name__)


# Lifespan context manager for startup/shutdown
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager"""
    # Startup
    logger.info("Starting IDS/IPS Backend API")
    logger.info(f"Environment: {settings.ENVIRONMENT}")
    logger.info(f"Database URL: {settings.DATABASE_URL.split('@')[1] if '@' in settings.DATABASE_URL else 'Not configured'}")
    
    # Create database tables
    Base.metadata.create_all(bind=engine)
    logger.info("[OK] Database tables created/verified")
    
    logger.info("[OK] Application startup complete")
    
    yield
    
    # Shutdown
    logger.info("Shutting down IDS/IPS Backend API")
    logger.info("[OK] Cleanup complete")


# Create FastAPI application
app = FastAPI(
    title="Enterprise IDS/IPS API",
    description="Production-ready Intrusion Detection & Prevention System - Local Docker Deployment",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
    lifespan=lifespan,
    redirect_slashes=False  # Disable automatic slash redirects
)

# Rate limiting middleware (added first, executes last)
app.add_middleware(RateLimitMiddleware, requests_per_minute=100)

# CORS Middleware for local development (added last, executes first)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Allow all origins in development
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
    allow_headers=["*"],
    expose_headers=["*"],
    max_age=3600,
)


# ============================================================================
# Health Check Endpoints
# ============================================================================

@app.get("/health", tags=["Health"])
async def health_check():
    """Health check endpoint for Docker healthcheck"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "service": "ids-ips-backend",
        "environment": settings.ENVIRONMENT
    }


@app.get("/", tags=["Root"])
async def root():
    """Root endpoint"""
    return {
        "message": "Enterprise IDS/IPS API - Local Docker Deployment",
        "version": "1.0.0",
        "docs": "/docs",
        "health": "/health"
    }


# ============================================================================
# API Routes
# ============================================================================

# Include all route modules
app.include_router(alerts.router, prefix="/api/alerts", tags=["Alerts"])
app.include_router(sensors.router, prefix="/api/sensors", tags=["Sensors"])
app.include_router(models.router, prefix="/api/models", tags=["Models"])
app.include_router(rl_policies.router, prefix="/api/rl", tags=["Reinforcement Learning"])
app.include_router(fl_coordinator.router, prefix="/api/fl", tags=["Federated Learning"])
app.include_router(admin.router, prefix="/api/admin", tags=["Admin"])
app.include_router(threat_response.router, prefix="/api/threat-response", tags=["Threat Response"])
app.include_router(online_learning.router, prefix="/api/learning", tags=["Online Learning"])
app.include_router(traffic.router, prefix="/api/traffic", tags=["Live Traffic"])
app.include_router(websockets_router.router, prefix="/ws", tags=["WebSockets"])


# ============================================================================
# Error Handlers
# ============================================================================

@app.exception_handler(HTTPException)
async def http_exception_handler(request, exc):
    """Handle HTTP exceptions"""
    return JSONResponse(
        status_code=exc.status_code,
        content={
            "error": exc.detail,
            "status_code": exc.status_code,
            "timestamp": datetime.utcnow().isoformat()
        }
    )


@app.exception_handler(Exception)
async def general_exception_handler(request, exc):
    """Handle general exceptions"""
    logger.error(f"Unhandled exception: {str(exc)}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content={
            "error": "Internal server error",
            "status_code": 500,
            "timestamp": datetime.utcnow().isoformat()
        }
    )


# ============================================================================
# Run Application (for local development)
# ============================================================================

if __name__ == "__main__":
    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.ENVIRONMENT == "development",
        log_level=settings.LOG_LEVEL.lower()
    )
