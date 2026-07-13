import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from typing import Dict, List, Optional, Tuple
import pickle
import os

from app.core.config import settings


class AnomalyDetector:
    """ML-based anomaly detection using Isolation Forest."""
    
    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self.feature_columns = [
            'failed_login_count',
            'login_hour',
            'login_frequency',
            'is_new_device',
            'impossible_travel',
            'unusual_country',
            'unusual_ip'
        ]
        self.is_trained = False
    
    def prepare_features(self, features: Dict) -> np.ndarray:
        """Prepare features for ML model."""
        feature_vector = []
        
        for col in self.feature_columns:
            value = features.get(col, 0)
            if isinstance(value, bool):
                value = 1 if value else 0
            feature_vector.append(value)
        
        return np.array([feature_vector])
    
    def train(self, login_logs: List[Dict]) -> None:
        """Train the Isolation Forest model on historical login data."""
        if not login_logs:
            raise ValueError("No training data provided")
        
        # Prepare training data
        X = []
        for log in login_logs:
            features = {
                'failed_login_count': log.get('failed_login_count', 0),
                'login_hour': log.get('login_hour', 0),
                'login_frequency': log.get('login_frequency', 0),
                'is_new_device': log.get('is_new_device', False),
                'impossible_travel': log.get('impossible_travel', False),
                'unusual_country': log.get('unusual_country', False),
                'unusual_ip': log.get('unusual_ip', False)
            }
            X.append([features.get(col, 0) for col in self.feature_columns])
        
        X = np.array(X)
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        
        # Train Isolation Forest
        self.model = IsolationForest(
            contamination=settings.ISOLATION_FOREST_CONTAMINATION,
            n_estimators=settings.ISOLATION_FOREST_N_ESTIMATORS,
            random_state=42,
            n_jobs=-1
        )
        
        self.model.fit(X_scaled)
        self.is_trained = True
    
    def predict(self, features: Dict) -> Tuple[float, str]:
        """
        Predict anomaly score and risk level for a login attempt.
        
        Returns:
            Tuple of (anomaly_score, risk_level)
            - anomaly_score: float between 0 and 1 (higher = more anomalous)
            - risk_level: 'normal', 'suspicious', or 'high_risk'
        """
        if not self.is_trained:
            # If model not trained, use rule-based scoring
            return self._rule_based_scoring(features)
        
        # Prepare features
        X = self.prepare_features(features)
        X_scaled = self.scaler.transform(X)
        
        # Get anomaly score (lower = more anomalous in Isolation Forest)
        raw_score = self.model.decision_function(X_scaled)[0]
        
        # Convert to 0-1 scale (higher = more anomalous)
        anomaly_score = 1 / (1 + np.exp(raw_score))
        
        # Determine risk level
        risk_level = self._determine_risk_level(anomaly_score, features)
        
        return anomaly_score, risk_level
    
    def _rule_based_scoring(self, features: Dict) -> Tuple[float, str]:
        """Fallback rule-based scoring when model is not trained."""
        score = 0.0
        
        # Weight different features
        if features.get('impossible_travel', False):
            score += 0.4
        if features.get('is_new_device', False):
            score += 0.15
        if features.get('unusual_country', False):
            score += 0.2
        if features.get('unusual_ip', False):
            score += 0.15
        if features.get('failed_login_count', 0) > 3:
            score += 0.2
        
        risk_level = self._determine_risk_level(score, features)
        
        return min(score, 1.0), risk_level
    
    def _determine_risk_level(self, anomaly_score: float, features: Dict) -> str:
        """Determine risk level based on anomaly score and features."""
        # High-risk indicators
        high_risk_triggers = [
            features.get('impossible_travel', False),
            features.get('failed_login_count', 0) >= settings.MAX_FAILED_ATTEMPTS
        ]
        
        if any(high_risk_triggers) or anomaly_score > 0.8:
            return 'high_risk'
        elif anomaly_score > settings.ANOMALY_THRESHOLD:
            return 'suspicious'
        else:
            return 'normal'
    
    def save_model(self, path: str = "anomaly_model.pkl") -> None:
        """Save the trained model to disk."""
        if not self.is_trained:
            raise ValueError("Model is not trained")
        
        model_data = {
            'model': self.model,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns,
            'is_trained': self.is_trained
        }
        
        with open(path, 'wb') as f:
            pickle.dump(model_data, f)
    
    def load_model(self, path: str = "anomaly_model.pkl") -> None:
        """Load a trained model from disk."""
        if not os.path.exists(path):
            raise FileNotFoundError(f"Model file not found: {path}")
        
        with open(path, 'rb') as f:
            model_data = pickle.load(f)
        
        self.model = model_data['model']
        self.scaler = model_data['scaler']
        self.feature_columns = model_data['feature_columns']
        self.is_trained = model_data['is_trained']
    
    def get_model_info(self) -> Dict:
        """Get information about the current model."""
        return {
            'is_trained': self.is_trained,
            'feature_columns': self.feature_columns,
            'model_type': 'IsolationForest' if self.model else None,
            'contamination': settings.ISOLATION_FOREST_CONTAMINATION,
            'n_estimators': settings.ISOLATION_FOREST_N_ESTIMATORS
        }


# Global instance
detector = AnomalyDetector()
