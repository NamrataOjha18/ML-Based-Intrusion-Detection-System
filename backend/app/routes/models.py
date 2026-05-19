"""ML Models API routes"""
from fastapi import APIRouter, HTTPException, UploadFile, File, Form
from typing import Dict, Any, Optional
from datetime import datetime
import os
import shutil
from pathlib import Path

router = APIRouter()

# Directory for uploaded models and datasets
UPLOAD_DIR = Path("uploads")
MODELS_DIR = UPLOAD_DIR / "models"
DATASETS_DIR = UPLOAD_DIR / "datasets"

# Create directories if they don't exist
MODELS_DIR.mkdir(parents=True, exist_ok=True)
DATASETS_DIR.mkdir(parents=True, exist_ok=True)

# Attack category definitions for specialization
ATTACK_CATEGORIES = {
    "ddos": ["SYN_FLOOD", "UDP_FLOOD", "ICMP_FLOOD", "HTTP_FLOOD", "ACK_FLOOD", "FIN_FLOOD", "RST_FLOOD"],
    "reconnaissance": ["PORT_SCAN", "NETWORK_SCAN", "OS_FINGERPRINTING", "VULN_SCAN", "BANNER_GRABBING"],
    "web_exploits": ["SQL_INJECTION", "XSS", "COMMAND_INJECTION", "PATH_TRAVERSAL", "XXE", "SSRF"],
    "malware": ["RANSOMWARE", "TROJAN", "BOTNET", "CRYPTOMINING", "WORM"],
    "apt": ["APT_BEACON", "DATA_EXFILTRATION", "LATERAL_MOVEMENT", "PRIVILEGE_ESCALATION"],
    "protocol": ["ARP_SPOOFING", "DNS_SPOOFING", "MITM", "SESSION_HIJACKING"],
    "dos": ["SLOWLORIS", "SLOW_POST", "DNS_AMPLIFICATION", "NTP_AMPLIFICATION"],
    "general": ["UNKNOWN", "ZERO_DAY", "POLYMORPHIC"]
}

# Mock model data
MODELS_DB = {
    "rf_classifier_v1": {
        "id": "rf_classifier_v1",
        "name": "Random Forest Classifier",
        "version": "1.0.0",
        "type": "classification",
        "algorithm": "Random Forest",
        "status": "deployed",
        "accuracy": 0.9534,
        "precision": 0.9421,
        "recall": 0.9387,
        "f1_score": 0.9404,
        "deployed_at": "2025-11-10T08:30:00Z",
        "trained_at": "2025-11-09T14:20:00Z",
        "dataset": "NSL-KDD",
        "samples_trained": 125973,
        "features": 41,
        "predictions_count": 15234,
        "specialization": ["general", "ddos", "reconnaissance"],  # Multi-purpose model
        "category_accuracy": {
            "general": 0.9534,
            "ddos": 0.9621,
            "reconnaissance": 0.9487
        }
    },
    "lstm_anomaly_v1": {
        "id": "lstm_anomaly_v1",
        "name": "LSTM Anomaly Detector",
        "version": "1.0.0",
        "type": "anomaly_detection",
        "algorithm": "LSTM Neural Network",
        "status": "deployed",
        "accuracy": 0.9112,
        "precision": 0.8934,
        "recall": 0.9023,
        "f1_score": 0.8978,
        "deployed_at": "2025-11-11T10:15:00Z",
        "trained_at": "2025-11-10T16:45:00Z",
        "dataset": "Custom Traffic Dataset",
        "samples_trained": 89456,
        "features": 20,
        "predictions_count": 8932,
        "specialization": ["apt", "malware", "protocol"],  # Specialized for APT/malware
        "category_accuracy": {
            "apt": 0.9234,
            "malware": 0.9087,
            "protocol": 0.9015
        }
    },
    "xgboost_classifier_v2": {
        "id": "xgboost_classifier_v2",
        "name": "XGBoost Classifier v2",
        "version": "2.0.0",
        "type": "classification",
        "algorithm": "XGBoost",
        "status": "training",
        "accuracy": 0.9645,
        "precision": 0.9567,
        "recall": 0.9589,
        "f1_score": 0.9578,
        "deployed_at": None,
        "trained_at": "2025-11-13T09:00:00Z",
        "dataset": "NSL-KDD + CICIDS2017",
        "samples_trained": 234567,
        "features": 78,
        "predictions_count": 0,
        "specialization": ["web_exploits", "dos"],  # Web attack specialist
        "category_accuracy": {
            "web_exploits": 0.9756,
            "dos": 0.9534
        }
    },
    "cnn_ddos_specialist": {
        "id": "cnn_ddos_specialist",
        "name": "CNN DDoS Specialist",
        "version": "1.0.0",
        "type": "classification",
        "algorithm": "Convolutional Neural Network",
        "status": "deployed",
        "accuracy": 0.9723,
        "precision": 0.9689,
        "recall": 0.9712,
        "f1_score": 0.9700,
        "deployed_at": "2025-11-12T14:30:00Z",
        "trained_at": "2025-11-12T08:15:00Z",
        "dataset": "CICDDoS2019",
        "samples_trained": 456789,
        "features": 85,
        "predictions_count": 12456,
        "specialization": ["ddos", "dos"],  # DDoS expert
        "category_accuracy": {
            "ddos": 0.9823,
            "dos": 0.9623
        }
    },
    "transformer_apt_detector": {
        "id": "transformer_apt_detector",
        "name": "Transformer APT Detector",
        "version": "1.0.0",
        "type": "sequence_analysis",
        "algorithm": "Transformer",
        "status": "deployed",
        "accuracy": 0.9401,
        "precision": 0.9312,
        "recall": 0.9456,
        "f1_score": 0.9384,
        "deployed_at": "2025-11-14T09:20:00Z",
        "trained_at": "2025-11-13T18:45:00Z",
        "dataset": "APT-PCAP + DARPA",
        "samples_trained": 345678,
        "features": 120,
        "predictions_count": 5678,
        "specialization": ["apt", "malware"],  # APT/Malware specialist
        "category_accuracy": {
            "apt": 0.9612,
            "malware": 0.9190
        }
    }
}

@router.get("")
async def list_models():
    """List all ML models"""
    return {
        "models": list(MODELS_DB.values()),
        "total": len(MODELS_DB)
    }

@router.get("/{model_id}")
async def get_model(model_id: str):
    """Get model by ID"""
    if model_id not in MODELS_DB:
        raise HTTPException(status_code=404, detail=f"Model {model_id} not found")
    return MODELS_DB[model_id]

@router.get("/{model_id}/metrics")
async def get_model_metrics(model_id: str):
    """Get detailed metrics for a model"""
    if model_id not in MODELS_DB:
        raise HTTPException(status_code=404, detail=f"Model {model_id} not found")
    
    model = MODELS_DB[model_id]
    return {
        "model_id": model_id,
        "accuracy": model["accuracy"],
        "precision": model["precision"],
        "recall": model["recall"],
        "f1_score": model["f1_score"],
        "confusion_matrix": {
            "true_positives": 8934,
            "true_negatives": 9123,
            "false_positives": 234,
            "false_negatives": 187
        },
        "roc_auc": 0.9712,
        "predictions_today": 1234,
        "avg_inference_time_ms": 2.3
    }

@router.post("/train")
async def train_model(config: Dict[str, Any]):
    """Start training a new model"""
    return {
        "status": "started",
        "job_id": "train_job_" + datetime.now().strftime("%Y%m%d_%H%M%S"),
        "message": "Model training started successfully",
        "estimated_time_minutes": 15,
        "dataset": config.get("dataset", "NSL-KDD"),
        "epochs": config.get("epochs", 50)
    }

@router.post("/{model_id}/deploy")
async def deploy_model(model_id: str):
    """Deploy a trained model"""
    if model_id not in MODELS_DB:
        raise HTTPException(status_code=404, detail=f"Model {model_id} not found")
    
    MODELS_DB[model_id]["status"] = "deployed"
    MODELS_DB[model_id]["deployed_at"] = datetime.now().isoformat() + "Z"
    
    return {
        "status": "success",
        "message": f"Model {model_id} deployed successfully",
        "model": MODELS_DB[model_id]
    }

@router.post("/{model_id}/stop")
async def stop_model(model_id: str):
    """Stop a deployed model"""
    if model_id not in MODELS_DB:
        raise HTTPException(status_code=404, detail=f"Model {model_id} not found")
    
    if MODELS_DB[model_id]["status"] != "deployed":
        raise HTTPException(status_code=400, detail=f"Model {model_id} is not deployed")
    
    MODELS_DB[model_id]["status"] = "stopped"
    MODELS_DB[model_id]["stopped_at"] = datetime.now().isoformat() + "Z"
    
    return {
        "status": "success",
        "message": f"Model {model_id} stopped successfully",
        "model": MODELS_DB[model_id]
    }

@router.delete("/{model_id}")
async def remove_model(model_id: str):
    """Remove a model completely"""
    if model_id not in MODELS_DB:
        raise HTTPException(status_code=404, detail=f"Model {model_id} not found")
    
    model = MODELS_DB[model_id]
    
    # Delete model file if it exists
    if "file_path" in model and model["file_path"]:
        file_path = Path(model["file_path"])
        if file_path.exists():
            try:
                file_path.unlink()
            except Exception as e:
                print(f"Warning: Could not delete file {file_path}: {e}")
    
    # Remove from database
    del MODELS_DB[model_id]
    
    return {
        "status": "success",
        "message": f"Model {model_id} removed successfully"
    }

@router.post("/consensus/predict")
async def consensus_predict(traffic_data: Dict[str, Any]):
    """
    Specialized Consensus-based attack detection
    Routes traffic to specialized model ensembles based on detected attack category
    """
    # Get all deployed models
    deployed_models = [m for m in MODELS_DB.values() if m["status"] == "deployed"]
    
    if not deployed_models:
        raise HTTPException(status_code=400, detail="No models are currently deployed")
    
    # Detect suspected attack category from traffic patterns
    suspected_category = _detect_attack_category(traffic_data)
    
    # Get specialized models for this attack category
    specialized_models = [
        m for m in deployed_models 
        if suspected_category in m.get("specialization", ["general"])
    ]
    
    # If no specialists, use general models
    if not specialized_models:
        specialized_models = [
            m for m in deployed_models 
            if "general" in m.get("specialization", [])
        ]
    
    # Fallback to all models if still none
    if not specialized_models:
        specialized_models = deployed_models
    
    # Simulate predictions from specialized models
    import random
    votes = []
    model_predictions = []
    
    for model in specialized_models:
        # Use category-specific accuracy if available
        category_accuracy = model.get("category_accuracy", {}).get(suspected_category)
        accuracy = category_accuracy if category_accuracy else model.get("accuracy", 0.9)
        
        # Simulate realistic prediction with model's category-specific accuracy
        is_attack = random.random() < 0.6  # Base probability
        confidence = accuracy + random.uniform(-0.1, 0.1)
        confidence = max(0.0, min(1.0, confidence))
        
        prediction_result = {
            "model_id": model["id"],
            "model_name": model["name"],
            "algorithm": model["algorithm"],
            "specialization": model.get("specialization", ["general"]),
            "prediction": "attack" if is_attack else "normal",
            "confidence": round(confidence, 4),
            "vote_weight": accuracy,  # Category-specific weight
            "category_expertise": round(accuracy, 4),
            "is_specialist": suspected_category in model.get("specialization", [])
        }
        
        model_predictions.append(prediction_result)
        
        if is_attack:
            votes.append(accuracy)  # Weighted vote
    
    # Calculate consensus with specialized weighting
    total_weight = sum(m["vote_weight"] for m in model_predictions)
    attack_weight = sum(votes)
    normal_weight = total_weight - attack_weight
    
    attack_ratio = attack_weight / total_weight if total_weight > 0 else 0
    attack_count = sum(1 for p in model_predictions if p["prediction"] == "attack")
    total_models = len(model_predictions)
    specialist_count = sum(1 for p in model_predictions if p["is_specialist"])
    
    # Consensus decision with specialized threshold adjustment
    # Lower threshold for specialist consensus (more trusted)
    consensus_threshold = 0.45 if specialist_count >= 2 else 0.5
    final_decision = "attack" if attack_ratio >= consensus_threshold else "normal"
    
    # Calculate overall confidence
    overall_confidence = attack_ratio if final_decision == "attack" else (1 - attack_ratio)
    
    return {
        "consensus_decision": final_decision,
        "confidence": round(overall_confidence, 4),
        "attack_ratio": round(attack_ratio, 4),
        "suspected_category": suspected_category,
        "vote_count": {
            "attack": attack_count,
            "normal": total_models - attack_count,
            "total": total_models,
            "specialists": specialist_count
        },
        "weighted_votes": {
            "attack_weight": round(attack_weight, 4),
            "normal_weight": round(normal_weight, 4),
            "total_weight": round(total_weight, 4)
        },
        "model_predictions": model_predictions,
        "threshold": consensus_threshold,
        "agreement_level": "unanimous" if attack_count in [0, total_models] else 
                          "strong" if abs(attack_ratio - 0.5) > 0.3 else "moderate",
        "ensemble_type": "specialized" if specialist_count > 0 else "general"
    }

def _detect_attack_category(traffic_data: Dict[str, Any]) -> str:
    """
    Heuristic attack category detection from traffic patterns
    In production, use lightweight classifier or rule-based detection
    """
    protocol = traffic_data.get("protocol", "").upper()
    dst_port = traffic_data.get("dst_port", 0)
    flags = traffic_data.get("flags", "")
    packet_size = traffic_data.get("packet_size", 0)
    
    # DDoS indicators
    if flags == "SYN" and packet_size < 100:
        return "ddos"
    if protocol == "UDP" and packet_size > 1400:
        return "ddos"
    
    # Reconnaissance indicators  
    if flags in ["SYN", "NULL", "FIN", "XMAS"]:
        return "reconnaissance"
    
    # Web exploit indicators
    if dst_port in [80, 443, 8080, 8443]:
        return "web_exploits"
    
    # Protocol attack indicators
    if protocol in ["ARP", "ICMP"]:
        return "protocol"
    
    # DoS indicators (application layer)
    if dst_port in [53, 123] and packet_size > 500:  # DNS/NTP amplification
        return "dos"
    
    # APT indicators (uncommon ports, specific patterns)
    if dst_port > 49152 or dst_port in [4444, 5555, 6666]:  # Common C2 ports
        return "apt"
    
    return "general"

@router.get("/ensembles")
async def get_ensembles():
    """Get specialized model ensembles grouped by attack category"""
    ensembles = {}
    
    for category, attack_types in ATTACK_CATEGORIES.items():
        # Find all deployed models specialized in this category
        specialized_models = [
            {
                "id": m["id"],
                "name": m["name"],
                "algorithm": m["algorithm"],
                "accuracy": m.get("category_accuracy", {}).get(category, m["accuracy"]),
                "status": m["status"]
            }
            for m in MODELS_DB.values()
            if category in m.get("specialization", []) and m["status"] == "deployed"
        ]
        
        ensembles[category] = {
            "category": category,
            "attack_types": attack_types,
            "models": specialized_models,
            "model_count": len(specialized_models),
            "avg_accuracy": round(sum(m["accuracy"] for m in specialized_models) / len(specialized_models), 4) if specialized_models else 0
        }
    
    return {
        "ensembles": ensembles,
        "total_categories": len(ATTACK_CATEGORIES),
        "total_specialists": sum(len(e["models"]) for e in ensembles.values())
    }

@router.get("/categories")
async def get_attack_categories():
    """List all attack categories and their associated attack types"""
    return {
        "categories": ATTACK_CATEGORIES,
        "total_categories": len(ATTACK_CATEGORIES),
        "total_attack_types": sum(len(types) for types in ATTACK_CATEGORIES.values())
    }

@router.post("/upload")
async def upload_model(
    file: UploadFile = File(...),
    name: str = Form(...),
    version: str = Form("1.0.0"),
    algorithm: str = Form("Unknown"),
    description: Optional[str] = Form(None)
):
    """
    Upload a trained model from Google Colab or local training
    Supports: .onnx, .h5, .pkl, .pt, .pth files
    """
    # Validate file extension
    allowed_extensions = {".onnx", ".h5", ".pkl", ".pt", ".pth", ".joblib"}
    file_ext = os.path.splitext(file.filename)[1].lower()
    
    if file_ext not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file format. Allowed: {', '.join(allowed_extensions)}"
        )
    
    # Generate unique model ID
    model_id = f"{name.lower().replace(' ', '_')}_{version.replace('.', '_')}"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{model_id}_{timestamp}{file_ext}"
    file_path = MODELS_DIR / filename
    
    # Save uploaded file
    try:
        with file_path.open("wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        file_size_mb = file_path.stat().st_size / (1024 * 1024)
        
        # Add to models database
        MODELS_DB[model_id] = {
            "id": model_id,
            "name": name,
            "version": version,
            "type": "classification",
            "algorithm": algorithm,
            "status": "uploaded",
            "file_path": str(file_path),
            "file_size_mb": round(file_size_mb, 2),
            "file_format": file_ext[1:],  # Remove the dot
            "description": description,
            "uploaded_at": datetime.now().isoformat() + "Z",
            "deployed_at": None,
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "predictions_count": 0
        }
        
        return {
            "status": "success",
            "message": f"Model '{name}' uploaded successfully",
            "model": MODELS_DB[model_id],
            "file_path": str(file_path),
            "file_size_mb": round(file_size_mb, 2)
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")

@router.post("/datasets/upload")
async def upload_dataset(
    file: UploadFile = File(...),
    name: str = Form(...),
    dataset_type: str = Form("training"),  # training, validation, test
    description: Optional[str] = Form(None)
):
    """
    Upload dataset for local training
    Supports: .csv, .pcap, .pcapng, .parquet files
    """
    # Validate file extension
    allowed_extensions = {".csv", ".pcap", ".pcapng", ".parquet", ".json"}
    file_ext = os.path.splitext(file.filename)[1].lower()
    
    if file_ext not in allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file format. Allowed: {', '.join(allowed_extensions)}"
        )
    
    # Generate unique filename
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_name = name.lower().replace(' ', '_')
    filename = f"{safe_name}_{dataset_type}_{timestamp}{file_ext}"
    file_path = DATASETS_DIR / filename
    
    # Save uploaded file
    try:
        with file_path.open("wb") as buffer:
            shutil.copyfileobj(file.file, buffer)
        
        file_size_mb = file_path.stat().st_size / (1024 * 1024)
        
        # Count rows for CSV files
        row_count = None
        if file_ext == ".csv":
            try:
                with file_path.open("r") as f:
                    row_count = sum(1 for _ in f) - 1  # Exclude header
            except:
                row_count = None
        
        return {
            "status": "success",
            "message": f"Dataset '{name}' uploaded successfully",
            "dataset": {
                "name": name,
                "type": dataset_type,
                "file_path": str(file_path),
                "file_format": file_ext[1:],
                "file_size_mb": round(file_size_mb, 2),
                "row_count": row_count,
                "description": description,
                "uploaded_at": datetime.now().isoformat() + "Z"
            }
        }
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Upload failed: {str(e)}")

@router.get("/datasets")
async def list_datasets():
    """List all uploaded datasets"""
    datasets = []
    
    for file_path in DATASETS_DIR.glob("*"):
        if file_path.is_file():
            file_size_mb = file_path.stat().st_size / (1024 * 1024)
            datasets.append({
                "name": file_path.stem,
                "file_path": str(file_path),
                "file_format": file_path.suffix[1:],
                "file_size_mb": round(file_size_mb, 2),
                "uploaded_at": datetime.fromtimestamp(file_path.stat().st_mtime).isoformat() + "Z"
            })
    
    return {
        "datasets": datasets,
        "total": len(datasets)
    }
