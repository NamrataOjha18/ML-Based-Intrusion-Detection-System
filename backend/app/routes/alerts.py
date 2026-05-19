# ============================================================================
# Alerts API Routes - Local Docker Deployment
# ============================================================================

from fastapi import APIRouter, Depends, HTTPException, Query, Path
from sqlalchemy.orm import Session
from sqlalchemy import func, text
from typing import List, Optional
from datetime import datetime, timedelta
import logging

from app.database import get_db
from app.models.alert import Alert
from app.schemas.alert import AlertCreate, AlertResponse, AlertListResponse
from app.auth.jwt_handler import get_current_user
from app.services.explainability import get_shap_explanation
from app.config import settings

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("", response_model=AlertListResponse)
@router.get("/", response_model=AlertListResponse)
async def list_alerts(
    skip: int = Query(0, ge=0, description="Number of records to skip"),
    limit: int = Query(50, ge=1, le=1000, description="Number of records to return"),
    severity: Optional[str] = Query(None, description="Filter by severity (low, medium, high, critical)"),
    attack_type: Optional[str] = Query(None, description="Filter by attack type"),
    sensor_id: Optional[str] = Query(None, description="Filter by sensor ID"),
    start_date: Optional[datetime] = Query(None, description="Start date filter"),
    end_date: Optional[datetime] = Query(None, description="End date filter"),
    sort: str = Query("desc", description="Sort order (asc, desc)"),
    db: Session = Depends(get_db)
):
    """
    Retrieve alerts from the running system.
    
    This endpoint queries the PostgreSQL database populated by sensor emulators.
    Supports filtering, pagination, and sorting.
    """
    try:
        # Build query
        query = db.query(Alert)
        
        # Apply filters
        if severity:
            query = query.filter(Alert.severity == severity)
        
        if attack_type:
            query = query.filter(Alert.attack_type == attack_type)
        
        if sensor_id:
            query = query.filter(Alert.sensor_id == sensor_id)
        
        if start_date:
            query = query.filter(Alert.timestamp >= start_date)
        
        if end_date:
            query = query.filter(Alert.timestamp <= end_date)
        
        # Get total count
        total = query.count()
        
        # Apply sorting
        if sort == "desc":
            query = query.order_by(Alert.timestamp.desc())
        else:
            query = query.order_by(Alert.timestamp.asc())
        
        # Apply pagination
        alerts = query.offset(skip).limit(limit).all()
        
        logger.info(f"Retrieved {len(alerts)} alerts (total: {total})")
        
        return AlertListResponse(
            alerts=[AlertResponse.from_orm(alert) for alert in alerts],
            total=total,
            skip=skip,
            limit=limit
        )
        
    except Exception as e:
        logger.error(f"Error retrieving alerts: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Error retrieving alerts: {str(e)}")


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(
    alert_id: int = Path(..., description="Alert ID"),
    db: Session = Depends(get_db)
):
    """
    Retrieve a specific alert by ID.
    """
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    return AlertResponse.from_orm(alert)


@router.get("/{alert_id}/explain")
async def explain_alert(
    alert_id: int = Path(..., description="Alert ID"),
    db: Session = Depends(get_db)
):
    """
    Get SHAP explainability for an alert.
    
    Returns feature importance and contribution to the detection decision.
    """
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    try:
        # Get SHAP explanation from ML service
        explanation = get_shap_explanation(alert.features, alert.model_used)
        
        return {
            "alert_id": alert_id,
            "model_used": alert.model_used,
            "prediction_score": alert.confidence,
            "shap_values": explanation["shap_values"],
            "base_value": explanation["base_value"],
            "feature_names": explanation["feature_names"],
            "top_features": explanation["top_features"]
        }
        
    except Exception as e:
        logger.error(f"Error generating explanation: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Error generating explanation: {str(e)}")


@router.post("/", response_model=AlertResponse, status_code=201)
async def create_alert(
    alert: AlertCreate,
    db: Session = Depends(get_db)
):
    """
    Create a new alert (used by sensor emulators).
    """
    try:
        db_alert = Alert(**alert.dict())
        db.add(db_alert)
        db.commit()
        db.refresh(db_alert)
        
        logger.info(f"Created alert {db_alert.id} from sensor {alert.sensor_id}")
        
        return AlertResponse.from_orm(db_alert)
        
    except Exception as e:
        db.rollback()
        logger.error(f"Error creating alert: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Error creating alert: {str(e)}")


@router.delete("/{alert_id}", status_code=204)
async def delete_alert(
    alert_id: int = Path(..., description="Alert ID"),
    db: Session = Depends(get_db),
    current_user = Depends(get_current_user)
):
    """
    Delete an alert (requires authentication).
    """
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    
    if not alert:
        raise HTTPException(status_code=404, detail=f"Alert {alert_id} not found")
    
    db.delete(alert)
    db.commit()
    
    logger.info(f"Deleted alert {alert_id} by user {current_user.username}")
    
    return None


@router.get("/stats/summary")
async def get_alert_stats(
    hours: int = Query(24, description="Number of hours to analyze"),
    db: Session = Depends(get_db)
):
    """
    Get alert statistics for dashboard.
    
    Returns summary metrics for the specified time period.
    """
    try:
        start_time = datetime.utcnow() - timedelta(hours=hours)
        
        # Total alerts
        total_alerts = db.query(Alert).filter(Alert.timestamp >= start_time).count()
        
        # Alerts by severity
        severity_stats = db.query(
            Alert.severity, 
            func.count(Alert.id)
        ).filter(
            Alert.timestamp >= start_time
        ).group_by(Alert.severity).all()
        
        # Alerts by attack type
        attack_stats = db.query(
            Alert.attack_type,
            func.count(Alert.id)
        ).filter(
            Alert.timestamp >= start_time
        ).group_by(Alert.attack_type).limit(10).all()
        
        # Alerts by sensor
        sensor_stats = db.query(
            Alert.sensor_id,
            func.count(Alert.id)
        ).filter(
            Alert.timestamp >= start_time
        ).group_by(Alert.sensor_id).all()
        
        # Recent trend (last 24 hours by hour)
        # Use SQLite-compatible date truncation
        if settings.DATABASE_URL.startswith("sqlite"):
            # SQLite: strftime('%Y-%m-%d %H:00:00', timestamp)
            hourly_stats = db.query(
                func.strftime('%Y-%m-%d %H:00:00', Alert.timestamp).label('hour'),
                func.count(Alert.id).label('count')
            ).filter(
                Alert.timestamp >= start_time
            ).group_by('hour').order_by('hour').all()
        else:
            # PostgreSQL: date_trunc('hour', timestamp)
            hourly_stats = db.query(
                func.date_trunc('hour', Alert.timestamp).label('hour'),
                func.count(Alert.id).label('count')
            ).filter(
                Alert.timestamp >= start_time
            ).group_by('hour').order_by('hour').all()
        
        return {
            "period_hours": hours,
            "start_time": start_time.isoformat(),
            "end_time": datetime.utcnow().isoformat(),
            "total_alerts": total_alerts,
            "by_severity": {sev: count for sev, count in severity_stats},
            "by_attack_type": {attack: count for attack, count in attack_stats},
            "by_sensor": {sensor: count for sensor, count in sensor_stats},
            "hourly_trend": [
                {"hour": str(hour), "count": count}
                for hour, count in hourly_stats
            ]
        }
        
    except Exception as e:
        logger.error(f"Error generating stats: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Error generating stats: {str(e)}")


@router.get("/live/stream")
async def get_live_alerts(
    limit: int = Query(10, ge=1, le=100),
    db: Session = Depends(get_db)
):
    """
    Get latest alerts for live dashboard updates.
    
    Returns the most recent alerts for real-time monitoring.
    """
    alerts = db.query(Alert).order_by(
        Alert.timestamp.desc()
    ).limit(limit).all()
    
    return {
        "alerts": [AlertResponse.from_orm(alert) for alert in alerts],
        "timestamp": datetime.utcnow().isoformat()
    }


@router.post("/seed-sample-data", status_code=201)
async def seed_sample_alerts(
    count: int = Query(5, ge=1, le=20, description="Number of sample alerts to create"),
    db: Session = Depends(get_db)
):
    """
    Create sample alerts for testing (development only).
    """
    import random
    
    # Attack types with realistic severity mappings
    attack_configs = [
        {'type': 'DDoS', 'severity': 'high', 'confidence': (0.85, 0.98)},
        {'type': 'SQL Injection', 'severity': 'critical', 'confidence': (0.90, 0.99)},
        {'type': 'Malware', 'severity': 'critical', 'confidence': (0.88, 0.99)},
        {'type': 'Ransomware', 'severity': 'critical', 'confidence': (0.92, 0.99)},
        {'type': 'Brute Force', 'severity': 'high', 'confidence': (0.80, 0.95)},
        {'type': 'XSS', 'severity': 'medium', 'confidence': (0.75, 0.92)},
        {'type': 'Phishing', 'severity': 'medium', 'confidence': (0.70, 0.90)},
        {'type': 'Port Scan', 'severity': 'low', 'confidence': (0.65, 0.85)},
        {'type': 'MITM', 'severity': 'high', 'confidence': (0.82, 0.96)},
        {'type': 'Zero Day', 'severity': 'critical', 'confidence': (0.85, 0.98)},
    ]
    
    protocols = ['TCP', 'UDP', 'HTTP', 'HTTPS']
    
    created_alerts = []
    
    try:
        for i in range(count):
            # Select attack type with realistic severity
            attack_config = random.choice(attack_configs)
            
            # Generate alert data with appropriate severity
            alert = Alert(
                sensor_id=f"sensor-{random.randint(1, 3):02d}",
                attack_type=attack_config['type'],
                severity=attack_config['severity'],
                confidence=round(random.uniform(*attack_config['confidence']), 2),
                source_ip=f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
                dest_ip=f"192.168.1.{random.randint(1, 254)}",
                source_port=random.randint(1024, 65535),
                dest_port=random.choice([80, 443, 22, 3306, 5432, 8080]),
                protocol=random.choice(protocols),
                model_used=random.choice(['RandomForest', 'LSTM', 'XGBoost', 'CNN']),
                timestamp=datetime.utcnow() - timedelta(minutes=random.randint(0, 60))
            )
            
            db.add(alert)
            created_alerts.append(alert)
        
        db.commit()
        
        # Refresh all alerts to get their IDs
        for alert in created_alerts:
            db.refresh(alert)
        
        logger.info(f"Created {count} sample alerts")
        
        return {
            "message": f"Successfully created {count} sample alerts",
            "alerts": [AlertResponse.from_orm(alert) for alert in created_alerts]
        }
        
    except Exception as e:
        db.rollback()
        logger.error(f"Error creating sample alerts: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Error creating sample alerts: {str(e)}")
