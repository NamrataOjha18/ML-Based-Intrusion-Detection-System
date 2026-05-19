# ============================================================================
# FastAPI Backend - Configuration for Local Docker Deployment
# ============================================================================

from pydantic_settings import BaseSettings
from typing import List, Optional
from functools import lru_cache
import os


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""
    
    # Application
    APP_NAME: str = "IDS-IPS-Backend"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False
    LOG_LEVEL: str = "INFO"
    
    # Database (PostgreSQL in Docker)
    DATABASE_URL: str = "postgresql://ids_user:changeme@postgres:5432/ids_ips"
    DB_POOL_SIZE: int = 20
    DB_MAX_OVERFLOW: int = 40
    
    # Redis (Docker service)
    REDIS_URL: str = "redis://:changeme@redis:6379/0"
    CELERY_BROKER_URL: str = "redis://:changeme@redis:6379/1"
    CELERY_RESULT_BACKEND: str = "redis://:changeme@redis:6379/2"
    
    # Security
    SECRET_KEY: str = "CHANGE_ME_IN_PRODUCTION_MINIMUM_32_CHARACTERS"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    
    # CORS
    CORS_ORIGINS: List[str] = ["http://localhost:3000", "http://localhost:3001", "http://localhost:5173", "http://localhost:5174"]
    
    # ML Models (Docker volume mount)
    ML_MODEL_PATH: str = "/app/models"
    MODEL_SERVER_URL: str = "http://model-server:8501"
    
    # File uploads
    MAX_UPLOAD_SIZE: int = 100 * 1024 * 1024  # 100MB
    
    # Rate limiting
    RATE_LIMIT_PER_MINUTE: int = 100
    
    # Pagination
    DEFAULT_PAGE_SIZE: int = 50
    MAX_PAGE_SIZE: int = 1000
    
    # Feature extraction
    FEATURE_DIM: int = 120
    
    # Prevention
    PREVENTION_ENABLED: bool = False
    PREVENTION_DRY_RUN: bool = True
    
    # Monitoring
    METRICS_ENABLED: bool = True
    SENTRY_DSN: Optional[str] = None
    
    # mTLS
    TLS_ENABLED: bool = False
    TLS_CERT_PATH: str = "/app/certs/server.crt"
    TLS_KEY_PATH: str = "/app/certs/server.key"
    TLS_CA_PATH: str = "/app/certs/ca.crt"
    
    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()


# Global settings instance
settings = get_settings()
