"""
SHAP explainability service for IDS/IPS Backend
"""
from typing import Dict, Any, Optional
import json

def get_shap_explanation(features: Optional[Dict], model_used: str = "Random Forest") -> Dict[str, Any]:
    """
    Get SHAP explanation for an alert
    For testing: returns mock explanation data
    
    Args:
        features: Alert features (JSON)
        model_used: Model name used for prediction
        
    Returns:
        Dictionary with SHAP values and feature importance
    """
    # Parse features if they're a JSON string
    if isinstance(features, str):
        try:
            features = json.loads(features)
        except:
            features = {}
    elif features is None:
        features = {}
    
    # Generate mock SHAP values based on features
    feature_importance = [
        {"name": "packet_size", "value": 0.25, "impact": "high"},
        {"name": "protocol_type", "value": 0.20, "impact": "high"},
        {"name": "connection_count", "value": 0.18, "impact": "medium"},
        {"name": "bytes_transferred", "value": 0.15, "impact": "medium"},
        {"name": "port_number", "value": 0.12, "impact": "low"},
        {"name": "time_interval", "value": 0.10, "impact": "low"}
    ]
    
    return {
        "shap_values": [0.25, 0.20, 0.18, 0.15, 0.12, 0.10],
        "base_value": 0.5,
        "feature_names": ["packet_size", "protocol_type", "connection_count", 
                         "bytes_transferred", "port_number", "time_interval"],
        "top_features": feature_importance
    }
