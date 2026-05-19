"""Federated Learning API routes"""
from fastapi import APIRouter
from typing import Dict, Any
from datetime import datetime
import random

router = APIRouter()

# Mock FL state
FL_STATE = {
    "is_training": False,
    "current_round": 0,
    "total_rounds": 10,
    "total_samples": 0
}

# Mock clients
CLIENTS_DB = [
    {
        "id": "client_edge_1",
        "location": "Edge Server 1",
        "status": "active",
        "num_samples": 15234,
        "local_accuracy": 0.923,
        "last_seen": "2 minutes ago"
    },
    {
        "id": "client_edge_2",
        "location": "Edge Server 2",
        "status": "active",
        "num_samples": 18456,
        "local_accuracy": 0.917,
        "last_seen": "1 minute ago"
    },
    {
        "id": "client_edge_3",
        "location": "Edge Server 3",
        "status": "training",
        "num_samples": 12987,
        "local_accuracy": 0.909,
        "last_seen": "30 seconds ago"
    },
    {
        "id": "client_cloud_1",
        "location": "Cloud Region US-East",
        "status": "active",
        "num_samples": 25678,
        "local_accuracy": 0.931,
        "last_seen": "5 minutes ago"
    }
]

# Mock training history
ROUND_HISTORY = []

@router.get("/status")
async def fl_status():
    """Get FL coordinator status"""
    total_samples = sum(client["num_samples"] for client in CLIENTS_DB)
    
    return {
        "status": "ready",
        "is_training": FL_STATE["is_training"],
        "current_round": FL_STATE["current_round"],
        "total_rounds": FL_STATE["total_rounds"],
        "active_clients": len([c for c in CLIENTS_DB if c["status"] == "active"]),
        "total_clients": len(CLIENTS_DB),
        "total_samples": total_samples
    }

@router.get("/clients")
async def list_clients():
    """List all FL clients"""
    return {
        "clients": CLIENTS_DB,
        "total": len(CLIENTS_DB)
    }

@router.get("/metrics")
async def get_metrics():
    """Get FL training metrics"""
    # Generate mock round history if empty
    global ROUND_HISTORY
    if not ROUND_HISTORY:
        for i in range(1, 11):
            ROUND_HISTORY.append({
                "round": i,
                "accuracy": 0.85 + (i * 0.01) + random.uniform(-0.02, 0.02),
                "loss": 0.5 - (i * 0.03) + random.uniform(-0.05, 0.05)
            })
    
    # Calculate global accuracy (weighted average)
    total_samples = sum(c["num_samples"] for c in CLIENTS_DB)
    global_accuracy = sum(
        c["local_accuracy"] * c["num_samples"] / total_samples
        for c in CLIENTS_DB
    )
    
    return {
        "global_accuracy": round(global_accuracy, 4),
        "round_history": ROUND_HISTORY,
        "client_contributions": [
            {"client_id": c["id"], "samples": c["num_samples"], "accuracy": c["local_accuracy"]}
            for c in CLIENTS_DB
        ]
    }

@router.post("/start-round")
async def start_training_round(config: Dict[str, Any]):
    """Start a new FL training round"""
    num_rounds = config.get("num_rounds", 10)
    min_clients = config.get("min_clients", 2)
    
    active_clients = [c for c in CLIENTS_DB if c["status"] in ["active", "training"]]
    
    if len(active_clients) < min_clients:
        return {
            "status": "error",
            "message": f"Not enough clients. Need {min_clients}, have {len(active_clients)}"
        }
    
    # Update FL state
    FL_STATE["is_training"] = True
    FL_STATE["total_rounds"] = num_rounds
    FL_STATE["current_round"] = 1
    
    # Mark clients as training
    for client in CLIENTS_DB[:min_clients]:
        client["status"] = "training"
    
    return {
        "status": "started",
        "round": 1,
        "total_rounds": num_rounds,
        "participating_clients": min_clients,
        "message": f"FL training started with {min_clients} clients"
    }
