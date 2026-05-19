"""
ML Model Detection Service
Integrates trained models with live traffic capture for real-time threat detection
"""

import logging
import numpy as np
from typing import Dict, Tuple, Optional
import os
import joblib
import json

logger = logging.getLogger(__name__)

class MLDetector:
    """ML-based threat detection using trained models"""
    
    def __init__(self, models_dir: str = "models"):
        self.models_dir = models_dir
        self.enabled = True
        self.models_loaded = False
        
        # Model storage
        self.rf_model = None
        self.xgb_model = None
        self.dnn_model = None
        self.scaler = None
        self.feature_names = None
        
        # Load models if available
        self._load_models()
    
    def _load_models(self):
        """Load trained models from disk"""
        try:
            # Check if models directory exists
            if not os.path.exists(self.models_dir):
                logger.warning(f"[ML] Models directory not found: {self.models_dir}")
                logger.info("[ML] Using heuristic detection only until models are loaded")
                return
            
            # Load Random Forest
            rf_path = os.path.join(self.models_dir, "random_forest_model.pkl")
            if os.path.exists(rf_path):
                self.rf_model = joblib.load(rf_path)
                logger.info("[ML] ✅ Random Forest model loaded")
            
            # Load XGBoost
            xgb_path = os.path.join(self.models_dir, "xgboost_model.pkl")
            if os.path.exists(xgb_path):
                self.xgb_model = joblib.load(xgb_path)
                logger.info("[ML] ✅ XGBoost model loaded")
            
            # Load Deep Neural Network
            dnn_path = os.path.join(self.models_dir, "deep_nn_model.h5")
            if os.path.exists(dnn_path):
                try:
                    from tensorflow import keras
                    self.dnn_model = keras.models.load_model(dnn_path)
                    logger.info("[ML] ✅ Deep Neural Network model loaded")
                except ImportError:
                    logger.warning("[ML] TensorFlow not installed, DNN model disabled")
            
            # Load scaler
            scaler_path = os.path.join(self.models_dir, "standard_scaler.pkl")
            if os.path.exists(scaler_path):
                self.scaler = joblib.load(scaler_path)
                logger.info("[ML] ✅ Feature scaler loaded")
            
            # Load feature names
            features_path = os.path.join(self.models_dir, "feature_names.json")
            if os.path.exists(features_path):
                with open(features_path, 'r') as f:
                    self.feature_names = json.load(f)
                logger.info(f"[ML] ✅ Feature names loaded ({len(self.feature_names)} features)")
            
            # Check if any models loaded
            if self.rf_model or self.xgb_model or self.dnn_model:
                self.models_loaded = True
                logger.info("[ML] 🎉 ML models successfully loaded and ready!")
                logger.info(f"[ML] Available models: RF={self.rf_model is not None}, "
                          f"XGB={self.xgb_model is not None}, DNN={self.dnn_model is not None}")
            else:
                logger.warning("[ML] No trained models found. Run ML_IDS_Training_Advanced.ipynb in Colab")
                logger.info("[ML] Instructions: backend/models/README.md")
                
        except Exception as e:
            logger.error(f"[ML] Error loading models: {e}")
            self.models_loaded = False
        
    def extract_features(self, packet_data: Dict) -> np.ndarray:
        """
        Extract 41 features from packet data matching NSL-KDD dataset format
        
        Feature order matches feature_names.json:
        duration, protocol_type, service, flag, src_bytes, dst_bytes, land,
        wrong_fragment, urgent, hot, num_failed_logins, logged_in, num_compromised,
        root_shell, su_attempted, num_root, num_file_creations, num_shells,
        num_access_files, num_outbound_cmds, is_host_login, is_guest_login,
        count, srv_count, serror_rate, srv_serror_rate, rerror_rate, srv_rerror_rate,
        same_srv_rate, diff_srv_rate, srv_diff_host_rate, dst_host_count,
        dst_host_srv_count, dst_host_same_srv_rate, dst_host_diff_srv_rate,
        dst_host_same_src_port_rate, dst_host_srv_diff_host_rate,
        dst_host_serror_rate, dst_host_srv_serror_rate, dst_host_rerror_rate,
        dst_host_srv_rerror_rate
        """
        try:
            # Protocol encoding (NSL-KDD: tcp=1, udp=2, icmp=3)
            protocol_map = {
                'TCP': 1, 'UDP': 2, 'ICMP': 3,
                'HTTP': 1, 'HTTPS': 1, 'DNS': 2,
                'SSH': 1, 'FTP': 1, 'SMTP': 1
            }
            protocol_type = protocol_map.get(packet_data.get('protocol', 'TCP'), 1)
            
            # Service encoding (based on destination port)
            dst_port = packet_data.get('destPort', 0)
            service_map = {
                80: 1, 443: 2, 22: 3, 21: 4, 23: 5, 25: 6,  # http, https, ssh, ftp, telnet, smtp
                53: 7, 110: 8, 143: 9, 3306: 10, 5432: 11,  # dns, pop3, imap, mysql, postgres
                3389: 12, 445: 13, 139: 14, 135: 15         # rdp, smb, netbios
            }
            service = service_map.get(dst_port, 0)
            
            # TCP flags encoding
            tcp_flags = packet_data.get('tcp_flags', '')
            flag_encoding = {
                'S': 1, 'SA': 2, 'SF': 3, 'R': 4, 'F': 5,
                'A': 6, 'P': 7, 'FP': 8, 'RA': 9
            }
            flag = flag_encoding.get(tcp_flags, 0)
            
            # Packet sizes
            packet_size = packet_data.get('packetSize', 0)
            src_bytes = packet_size  # Approximate
            dst_bytes = 0  # Not available in single packet
            
            # Connection features
            land = 1 if packet_data.get('sourceIp') == packet_data.get('destIp') else 0
            wrong_fragment = 0  # Would need fragmentation info
            urgent = 1 if 'U' in tcp_flags else 0
            
            # Content features (estimated from packet characteristics)
            hot = 1 if dst_port in [22, 23, 3389, 445] else 0  # Access to sensitive services
            num_failed_logins = 0  # Would need session tracking
            logged_in = 0  # Would need session state
            num_compromised = 0  # Would need historical analysis
            root_shell = 0  # Would need payload inspection
            su_attempted = 0  # Would need payload inspection
            num_root = 0  # Would need historical analysis
            num_file_creations = 0  # Would need filesystem monitoring
            num_shells = 0  # Would need process monitoring
            num_access_files = 0  # Would need file access monitoring
            num_outbound_cmds = 0  # Would need command tracking
            is_host_login = 1 if dst_port in [22, 23, 3389] else 0
            is_guest_login = 0  # Would need authentication tracking
            
            # Traffic features (simplified - would need connection history)
            count = 1  # Number of connections to same host (simplified)
            srv_count = 1  # Number of connections to same service (simplified)
            serror_rate = 1.0 if 'R' in tcp_flags else 0.0  # SYN error rate
            srv_serror_rate = serror_rate
            rerror_rate = 0.0  # REJ error rate
            srv_rerror_rate = 0.0
            same_srv_rate = 1.0  # Percentage of same service connections
            diff_srv_rate = 0.0  # Percentage of different service connections
            srv_diff_host_rate = 0.0  # Different hosts for same service
            
            # Host-based features (simplified)
            dst_host_count = 1  # Connections to destination host
            dst_host_srv_count = 1  # Connections to destination service
            dst_host_same_srv_rate = 1.0
            dst_host_diff_srv_rate = 0.0
            dst_host_same_src_port_rate = 0.0
            dst_host_srv_diff_host_rate = 0.0
            dst_host_serror_rate = serror_rate
            dst_host_srv_serror_rate = serror_rate
            dst_host_rerror_rate = 0.0
            dst_host_srv_rerror_rate = 0.0
            
            # Build 41-feature vector in exact order
            features = [
                0,  # duration (not available from single packet)
                protocol_type,
                service,
                flag,
                src_bytes,
                dst_bytes,
                land,
                wrong_fragment,
                urgent,
                hot,
                num_failed_logins,
                logged_in,
                num_compromised,
                root_shell,
                su_attempted,
                num_root,
                num_file_creations,
                num_shells,
                num_access_files,
                num_outbound_cmds,
                is_host_login,
                is_guest_login,
                count,
                srv_count,
                serror_rate,
                srv_serror_rate,
                rerror_rate,
                srv_rerror_rate,
                same_srv_rate,
                diff_srv_rate,
                srv_diff_host_rate,
                dst_host_count,
                dst_host_srv_count,
                dst_host_same_srv_rate,
                dst_host_diff_srv_rate,
                dst_host_same_src_port_rate,
                dst_host_srv_diff_host_rate,
                dst_host_serror_rate,
                dst_host_srv_serror_rate,
                dst_host_rerror_rate,
                dst_host_srv_rerror_rate,
            ]
            
            return np.array(features, dtype=np.float64)
            
        except Exception as e:
            logger.error(f"Error extracting features: {e}")
            return np.zeros(41)  # Return 41-dimensional zero vector on error
    
    def predict(self, packet_data: Dict) -> Tuple[str, str, float]:
        """
        Use ML models to predict threat from packet data
        
        Returns:
            (threat_level, attack_type, confidence)
        """
        if not self.enabled or not self.models_loaded:
            return None, None, None
        
        try:
            # Extract features
            features = self.extract_features(packet_data)
            
            # Scale features
            if self.scaler is not None:
                features_scaled = self.scaler.transform([features])
            else:
                features_scaled = features.reshape(1, -1)
            
            # Consensus voting from multiple models
            predictions = []
            confidences = []
            
            # Random Forest prediction
            if self.rf_model is not None:
                try:
                    rf_pred = self.rf_model.predict(features_scaled)[0]
                    rf_proba = self.rf_model.predict_proba(features_scaled)[0]
                    predictions.append(rf_pred)
                    confidences.append(rf_proba[1] if rf_pred == 1 else rf_proba[0])
                except Exception as e:
                    logger.debug(f"RF prediction error: {e}")
            
            # XGBoost prediction
            if self.xgb_model is not None:
                try:
                    xgb_pred = self.xgb_model.predict(features_scaled)[0]
                    xgb_proba = self.xgb_model.predict_proba(features_scaled)[0]
                    predictions.append(xgb_pred)
                    confidences.append(xgb_proba[1] if xgb_pred == 1 else xgb_proba[0])
                except Exception as e:
                    logger.debug(f"XGB prediction error: {e}")
            
            # Deep Neural Network prediction
            if self.dnn_model is not None:
                try:
                    # DNN uses MinMax scaling - approximate it
                    dnn_pred_proba = self.dnn_model.predict(features_scaled, verbose=0)[0][0]
                    dnn_pred = 1 if dnn_pred_proba > 0.5 else 0
                    predictions.append(dnn_pred)
                    confidences.append(dnn_pred_proba if dnn_pred == 1 else 1 - dnn_pred_proba)
                except Exception as e:
                    logger.debug(f"DNN prediction error: {e}")
            
            # No models made predictions
            if not predictions:
                return None, None, None
            
            # Consensus voting
            attack_votes = sum(predictions)
            total_votes = len(predictions)
            avg_confidence = sum(confidences) / len(confidences)
            
            # Decision: majority vote
            is_attack = attack_votes >= (total_votes / 2)
            
            if is_attack:
                # Determine threat level based on confidence
                if avg_confidence > 0.9:
                    threat_level = 'critical'
                elif avg_confidence > 0.75:
                    threat_level = 'high'
                elif avg_confidence > 0.6:
                    threat_level = 'medium'
                else:
                    threat_level = 'low'
                
                # Classify attack type based on packet characteristics
                attack_type = self._classify_attack_type(packet_data, features)
                
                logger.info(f"[ML] 🚨 ATTACK DETECTED: {attack_type} - {threat_level.upper()} "
                          f"(confidence: {avg_confidence:.2%}, votes: {attack_votes}/{total_votes})")
                
                return threat_level, attack_type, avg_confidence
            else:
                return 'normal', None, avg_confidence
                
        except Exception as e:
            logger.error(f"[ML] Prediction error: {e}")
            return None, None, None
    
    def _classify_attack_type(self, packet_data: Dict, features: np.ndarray) -> str:
        """Classify the type of attack based on packet characteristics"""
        
        dst_port = packet_data.get('destPort', 0)
        tcp_flags = packet_data.get('tcp_flags', '')
        packet_size = packet_data.get('packetSize', 0)
        protocol = packet_data.get('protocol', 'TCP')
        
        # Port scanning detection
        if 'S' in tcp_flags and 'A' not in tcp_flags:
            return 'Port Scanning (SYN Scan)'
        
        # DOS attack patterns
        if packet_size > 1400 or protocol == 'ICMP':
            return 'Denial of Service'
        
        # Remote access attempts
        if dst_port in [22, 23, 3389]:
            return 'Remote Access Attempt'
        
        # Database intrusion
        if dst_port in [1433, 3306, 5432, 27017]:
            return 'Database Intrusion Attempt'
        
        # Web attacks
        if dst_port in [80, 443, 8080, 8443]:
            return 'Web Application Attack'
        
        # Privilege escalation indicators
        if dst_port < 1024 and dst_port not in [80, 443, 22, 21, 25]:
            return 'Privilege Escalation Attempt'
        
        # Default
        return 'Network Intrusion'
    
    def enable(self):
        """Enable ML detection"""
        self.enabled = True
        logger.info("[ML] ML detection enabled")
    
    def disable(self):
        """Disable ML detection"""
        self.enabled = False
        logger.info("[ML] ML detection disabled")


# Global ML detector instance
ml_detector = MLDetector()
