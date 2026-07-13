from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import User
from app.routers.schemas import PredictionRequest, PredictionResponse
from app.routers.auth import get_current_user
from app.services import LoginMonitorService, RuleEngine
from app.ml import detector

router = APIRouter(prefix="/predict", tags=["Prediction"])


@router.post("/", response_model=PredictionResponse)
def predict_anomaly(
    request: PredictionRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """
    Predict anomaly for a login attempt without logging it.
    Useful for pre-login risk assessment.
    """
    # Extract features
    features = LoginMonitorService.extract_features(
        db=db,
        user_id=request.user_id,
        ip_address=request.ip_address,
        user_agent=request.user_agent,
        country=request.country,
        city=request.city,
        latitude=request.latitude,
        longitude=request.longitude,
        device_id=request.device_id
    )
    
    # Run ML prediction
    anomaly_score, risk_level = detector.predict(features)
    
    # Run rule engine
    rule_flags = RuleEngine.evaluate_all_rules(
        db=db,
        user_id=request.user_id,
        ip_address=request.ip_address,
        device_id=features['device_id'],
        country=request.country or "",
        latitude=request.latitude or 0.0,
        longitude=request.longitude or 0.0
    )
    
    # Prepare response
    response = PredictionResponse(
        anomaly_score=anomaly_score,
        risk_level=risk_level,
        features=features,
        rule_flags=rule_flags
    )
    
    return response


@router.get("/model-info")
def get_model_info(current_user: User = Depends(get_current_user)):
    """Get information about the current ML model."""
    if not current_user.is_admin:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin access required"
        )
    
    return detector.get_model_info()
