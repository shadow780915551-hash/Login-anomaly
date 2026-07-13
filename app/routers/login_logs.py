from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime, timedelta

from app.database import get_db
from app.models import LoginLog, User
from app.routers.schemas import LoginLogCreate, LoginLogResponse
from app.routers.auth import get_current_user
from app.services import LoginMonitorService, RuleEngine
from app.ml import detector

router = APIRouter(prefix="/logs", tags=["Login Logs"])


@router.post("/", response_model=LoginLogResponse, status_code=status.HTTP_201_CREATED)
def create_login_log(
    log_data: LoginLogCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Create a new login log entry with anomaly detection."""
    # Extract features
    features = LoginMonitorService.extract_features(
        db=db,
        user_id=log_data.user_id,
        ip_address=log_data.ip_address,
        user_agent=log_data.user_agent,
        country=log_data.country,
        city=log_data.city,
        latitude=log_data.latitude,
        longitude=log_data.longitude,
        device_id=log_data.device_id
    )
    
    # Run ML prediction
    anomaly_score, risk_level = detector.predict(features)
    
    # Run rule engine
    rule_flags = RuleEngine.evaluate_all_rules(
        db=db,
        user_id=log_data.user_id,
        ip_address=log_data.ip_address,
        device_id=features['device_id'],
        country=log_data.country or "",
        latitude=log_data.latitude or 0.0,
        longitude=log_data.longitude or 0.0
    )
    
    # Create login log
    new_log = LoginLog(
        user_id=log_data.user_id,
        device_id=features['device_id'],
        ip_address=log_data.ip_address,
        user_agent=log_data.user_agent,
        browser=features['browser'],
        operating_system=features['operating_system'],
        device_type=features['device_type'],
        country=log_data.country,
        city=log_data.city,
        latitude=log_data.latitude,
        longitude=log_data.longitude,
        success=log_data.success,
        failure_reason=log_data.failure_reason,
        failed_login_count=features['failed_login_count'],
        login_hour=features['login_hour'],
        login_frequency=features['login_frequency'],
        is_new_device=features['is_new_device'],
        impossible_travel=features['impossible_travel'],
        unusual_country=features['unusual_country'],
        unusual_ip=features['unusual_ip'],
        anomaly_score=anomaly_score,
        risk_level=risk_level,
        flag_impossible_travel=rule_flags['impossible_travel'],
        flag_new_device=rule_flags['new_device'],
        flag_brute_force=rule_flags['brute_force'],
        flag_multiple_failed=rule_flags['multiple_failed'],
        flag_different_country=rule_flags['different_country']
    )
    
    db.add(new_log)
    
    # Record device if successful login
    if log_data.success:
        LoginMonitorService.record_device(
            db=db,
            user_id=log_data.user_id,
            device_id=features['device_id'],
            browser=features['browser'],
            os=features['operating_system'],
            device_type=features['device_type']
        )
    
    db.commit()
    db.refresh(new_log)
    
    return new_log


@router.get("/", response_model=List[LoginLogResponse])
def get_login_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    user_id: Optional[int] = None,
    risk_level: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get login logs with optional filtering."""
    query = db.query(LoginLog)
    
    # Filter by user if not admin
    if not current_user.is_admin:
        query = query.filter(LoginLog.user_id == current_user.id)
    elif user_id:
        query = query.filter(LoginLog.user_id == user_id)
    
    # Filter by risk level
    if risk_level:
        query = query.filter(LoginLog.risk_level == risk_level)
    
    logs = query.order_by(LoginLog.created_at.desc()).offset(skip).limit(limit).all()
    
    return logs


@router.get("/stats")
def get_login_stats(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get login statistics."""
    query = db.query(LoginLog)
    
    if not current_user.is_admin:
        query = query.filter(LoginLog.user_id == current_user.id)
    
    total_logins = query.count()
    successful_logins = query.filter(LoginLog.success == True).count()
    failed_logins = query.filter(LoginLog.success == False).count()
    
    high_risk_count = query.filter(LoginLog.risk_level == 'high_risk').count()
    suspicious_count = query.filter(LoginLog.risk_level == 'suspicious').count()
    normal_count = query.filter(LoginLog.risk_level == 'normal').count()
    
    return {
        "total_logins": total_logins,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "high_risk_count": high_risk_count,
        "suspicious_count": suspicious_count,
        "normal_count": normal_count
    }


@router.get("/{log_id}", response_model=LoginLogResponse)
def get_login_log(
    log_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    """Get a specific login log by ID."""
    log = db.query(LoginLog).filter(LoginLog.id == log_id).first()
    
    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Login log not found"
        )
    
    # Check permissions
    if not current_user.is_admin and log.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to view this log"
        )
    
    return log
