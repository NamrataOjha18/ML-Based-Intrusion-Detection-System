# ============================================================================
# Online Learning & Adaptive Detection API Routes
# ============================================================================

from fastapi import APIRouter, HTTPException, Query
from typing import Dict, List, Any, Optional
from datetime import datetime
import logging

from app.services.online_learning import online_learning_engine

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/status")
async def get_online_learning_status():
    """
    Get current status of online learning system
    
    Returns buffer size, training stats, discovered patterns, etc.
    """
    try:
        status = online_learning_engine.get_status()
        return status
    except Exception as e:
        logger.error(f"Error getting online learning status: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/process-traffic")
async def process_traffic(traffic_data: Dict[str, Any]):
    """
    Process incoming traffic for online learning and anomaly detection
    
    Traffic is added to the learning buffer and analyzed for:
    - Anomalous behavior (unknown attack patterns)
    - Pattern discovery (new attacker footprints)
    - Auto-training triggers
    
    Example request body:
    {
        "features": {
            "packet_size": 1024,
            "packet_rate": 5000,
            "dest_port": 80,
            "protocol": "TCP",
            "flags": 2,
            "payload_entropy": 0.85
        },
        "source_ip": "192.168.1.100",
        "attack_type": "DDoS",  // optional, if confirmed
        "label": 1,  // optional, 1 for attack, 0 for normal
        "confidence": 0.95
    }
    """
    try:
        result = online_learning_engine.process_traffic(traffic_data)
        
        # If auto-retraining is triggered
        if result.get("should_retrain"):
            retrain_result = online_learning_engine.trigger_retraining()
            result["retraining"] = retrain_result
        
        return result
        
    except Exception as e:
        logger.error(f"Error processing traffic: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/trigger-training")
async def trigger_manual_training(model_id: Optional[str] = None):
    """
    Manually trigger model retraining with buffered data
    
    Args:
        model_id: Optional specific model to retrain
    """
    try:
        result = online_learning_engine.trigger_retraining(model_id)
        return result
    except Exception as e:
        logger.error(f"Error triggering training: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/discovered-patterns")
async def get_discovered_patterns(
    limit: int = Query(20, ge=1, le=100, description="Number of patterns to return"),
    severity: Optional[str] = Query(None, description="Filter by severity (low, medium, high, critical)")
):
    """
    Get attack patterns discovered through online learning
    
    These are new, previously unknown attack behaviors that the system
    has automatically detected and fingerprinted from network traffic.
    """
    try:
        patterns = online_learning_engine.get_discovered_patterns()
        
        # Filter by severity if specified
        if severity:
            patterns = [p for p in patterns if p.get("severity") == severity.lower()]
        
        # Sort by discovery time (most recent first)
        patterns = sorted(
            patterns,
            key=lambda x: x.get("discovered_at", ""),
            reverse=True
        )[:limit]
        
        return {
            "total": len(online_learning_engine.get_discovered_patterns()),
            "filtered": len(patterns),
            "patterns": patterns
        }
        
    except Exception as e:
        logger.error(f"Error getting discovered patterns: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/training-history")
async def get_training_history(
    limit: int = Query(50, ge=1, le=200, description="Number of iterations to return")
):
    """
    Get history of auto-training iterations and accuracy improvements
    """
    try:
        status = online_learning_engine.get_status()
        history = status["statistics"].get("model_accuracy_trend", [])
        
        # Return most recent iterations
        recent_history = history[-limit:]
        
        return {
            "total_iterations": len(history),
            "history": recent_history,
            "current_accuracy": recent_history[-1]["accuracy"] if recent_history else None,
            "baseline_accuracy": 0.92,
            "improvement": recent_history[-1]["accuracy"] - 0.92 if recent_history else 0
        }
        
    except Exception as e:
        logger.error(f"Error getting training history: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.put("/config")
async def update_config(config: Dict[str, Any]):
    """
    Update online learning configuration
    
    Example request body:
    {
        "enabled": true,
        "batch_size": 500,
        "anomaly_detection": true,
        "pattern_discovery": true,
        "auto_update_models": true,
        "anomaly_threshold": 0.15
    }
    """
    try:
        result = online_learning_engine.update_config(config)
        return result
    except Exception as e:
        logger.error(f"Error updating config: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/statistics")
async def get_statistics():
    """
    Get detailed statistics about online learning performance
    """
    try:
        status = online_learning_engine.get_status()
        stats = status["statistics"]
        
        return {
            "total_samples_processed": stats["total_samples_processed"],
            "training_iterations": stats["training_iterations"],
            "anomalies_detected": stats["anomalies_detected"],
            "patterns_discovered": stats["patterns_discovered"],
            "last_training": stats["last_training"],
            "avg_samples_per_training": (
                stats["total_samples_processed"] / stats["training_iterations"]
                if stats["training_iterations"] > 0 else 0
            ),
            "anomaly_detection_rate": (
                stats["anomalies_detected"] / stats["total_samples_processed"]
                if stats["total_samples_processed"] > 0 else 0
            )
        }
        
    except Exception as e:
        logger.error(f"Error getting statistics: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@router.post("/simulate-traffic-learning")
async def simulate_traffic_learning(
    sample_count: int = Query(100, ge=10, le=1000, description="Number of traffic samples to simulate")
):
    """
    Simulate processing network traffic for testing online learning
    
    Generates realistic traffic patterns including normal traffic and attacks
    """
    import random
    
    try:
        results = {
            "processed": 0,
            "anomalies": 0,
            "patterns_discovered": 0,
            "retraining_triggered": False
        }
        
        attack_types = [
            {"type": "normal", "weight": 0.7},
            {"type": "DDoS", "weight": 0.1},
            {"type": "Port Scan", "weight": 0.1},
            {"type": "Malware", "weight": 0.05},
            {"type": "Unknown Attack", "weight": 0.05}
        ]
        
        for i in range(sample_count):
            # Random attack type selection
            rand = random.random()
            cumulative = 0
            selected_type = "normal"
            
            for attack in attack_types:
                cumulative += attack["weight"]
                if rand <= cumulative:
                    selected_type = attack["type"]
                    break
            
            # Generate traffic features
            is_attack = selected_type != "normal"
            traffic = {
                "features": {
                    "packet_size": random.randint(64, 1500) if not is_attack else random.randint(100, 2000),
                    "packet_rate": random.randint(10, 200) if not is_attack else random.randint(500, 10000),
                    "dest_port": random.choice([80, 443, 22, 3306, 8080]),
                    "protocol": random.choice(["TCP", "UDP"]),
                    "flags": random.randint(0, 63),
                    "payload_entropy": random.uniform(0.3, 0.9)
                },
                "source_ip": f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}",
                "attack_type": selected_type if is_attack else None,
                "label": 1 if is_attack else 0,
                "confidence": random.uniform(0.85, 0.99) if is_attack else None
            }
            
            # Process traffic
            result = online_learning_engine.process_traffic(traffic)
            
            results["processed"] += 1
            if result.get("is_anomaly"):
                results["anomalies"] += 1
            if result.get("new_pattern"):
                results["patterns_discovered"] += 1
            if result.get("should_retrain") and not results["retraining_triggered"]:
                retrain_result = online_learning_engine.trigger_retraining()
                results["retraining_triggered"] = retrain_result.get("status") == "completed"
                results["retraining_result"] = retrain_result
        
        return {
            "simulation_complete": True,
            "samples_generated": sample_count,
            "results": results,
            "current_status": online_learning_engine.get_status()
        }
        
    except Exception as e:
        logger.error(f"Error simulating traffic learning: {e}")
        raise HTTPException(status_code=500, detail=str(e))
