import pytest
import numpy as np
from app.ml.anomaly_detector import AnomalyDetector


def test_anomaly_detector_initialization():
    """Test anomaly detector initialization."""
    detector = AnomalyDetector()
    assert detector.model is None
    assert detector.is_trained is False
    assert len(detector.feature_columns) == 7


def test_prepare_features():
    """Test feature preparation."""
    detector = AnomalyDetector()
    features = {
        'failed_login_count': 5,
        'login_hour': 14,
        'login_frequency': 10,
        'is_new_device': True,
        'impossible_travel': False,
        'unusual_country': True,
        'unusual_ip': False
    }
    
    X = detector.prepare_features(features)
    assert X.shape == (1, 7)
    assert X[0][0] == 5  # failed_login_count
    assert X[0][3] == 1  # is_new_device (True -> 1)


def test_rule_based_scoring():
    """Test rule-based scoring when model is not trained."""
    detector = AnomalyDetector()
    features = {
        'failed_login_count': 10,
        'impossible_travel': True,
        'is_new_device': False,
        'unusual_country': False,
        'unusual_ip': False
    }
    
    score, risk_level = detector.predict(features)
    assert 0 <= score <= 1
    assert risk_level in ['normal', 'suspicious', 'high_risk']


def test_determine_risk_level():
    """Test risk level determination."""
    detector = AnomalyDetector()
    
    # Normal
    risk = detector._determine_risk_level(0.3, {})
    assert risk == 'normal'
    
    # Suspicious
    risk = detector._determine_risk_level(0.6, {})
    assert risk == 'suspicious'
    
    # High risk
    risk = detector._determine_risk_level(0.9, {})
    assert risk == 'high_risk'
    
    # High risk due to impossible travel
    risk = detector._determine_risk_level(0.3, {'impossible_travel': True})
    assert risk == 'high_risk'


def test_train_with_data():
    """Test model training with synthetic data."""
    detector = AnomalyDetector()
    
    # Generate synthetic training data
    training_data = []
    for _ in range(100):
        training_data.append({
            'failed_login_count': np.random.randint(0, 5),
            'login_hour': np.random.randint(0, 24),
            'login_frequency': np.random.randint(0, 20),
            'is_new_device': np.random.choice([True, False]),
            'impossible_travel': np.random.choice([True, False]),
            'unusual_country': np.random.choice([True, False]),
            'unusual_ip': np.random.choice([True, False])
        })
    
    detector.train(training_data)
    assert detector.is_trained is True
    assert detector.model is not None


def test_predict_after_training():
    """Test prediction after model training."""
    detector = AnomalyDetector()
    
    # Train with synthetic data
    training_data = []
    for _ in range(50):
        training_data.append({
            'failed_login_count': np.random.randint(0, 3),
            'login_hour': np.random.randint(0, 24),
            'login_frequency': np.random.randint(0, 10),
            'is_new_device': np.random.choice([True, False]),
            'impossible_travel': np.random.choice([True, False]),
            'unusual_country': np.random.choice([True, False]),
            'unusual_ip': np.random.choice([True, False])
        })
    
    detector.train(training_data)
    
    # Test prediction
    features = {
        'failed_login_count': 0,
        'login_hour': 10,
        'login_frequency': 1,
        'is_new_device': False,
        'impossible_travel': False,
        'unusual_country': False,
        'unusual_ip': False
    }
    
    score, risk_level = detector.predict(features)
    assert 0 <= score <= 1
    assert risk_level in ['normal', 'suspicious', 'high_risk']


def test_get_model_info():
    """Test getting model information."""
    detector = AnomalyDetector()
    info = detector.get_model_info()
    
    assert 'is_trained' in info
    assert 'feature_columns' in info
    assert 'model_type' in info
    assert info['is_trained'] is False
