from sqlalchemy import Column, Integer, String, DateTime, Float, ForeignKey, Boolean
from sqlalchemy.sql import func
from sqlalchemy.orm import relationship
from app.database.base import Base


class LoginLog(Base):
    """Login log model for tracking login attempts and anomaly detection."""
    
    __tablename__ = "login_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)
    device_id = Column(String, index=True)
    
    # Request metadata
    ip_address = Column(String, nullable=False)
    user_agent = Column(String)
    browser = Column(String)
    operating_system = Column(String)
    device_type = Column(String)
    
    # Geolocation data
    country = Column(String, index=True)
    city = Column(String)
    latitude = Column(Float)
    longitude = Column(Float)
    
    # Login status
    success = Column(Boolean, default=False)
    failure_reason = Column(String)
    
    # ML features
    failed_login_count = Column(Integer, default=0)
    login_hour = Column(Integer)
    login_frequency = Column(Integer, default=0)
    is_new_device = Column(Boolean, default=False)
    impossible_travel = Column(Boolean, default=False)
    unusual_country = Column(Boolean, default=False)
    unusual_ip = Column(Boolean, default=False)
    
    # Anomaly detection results
    anomaly_score = Column(Float)
    risk_level = Column(String)  # 'normal', 'suspicious', 'high_risk'
    
    # Rule-based flags
    flag_impossible_travel = Column(Boolean, default=False)
    flag_new_device = Column(Boolean, default=False)
    flag_brute_force = Column(Boolean, default=False)
    flag_multiple_failed = Column(Boolean, default=False)
    flag_different_country = Column(Boolean, default=False)
    
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    
    # Relationships
    user = relationship("User", backref="login_logs")
    
    def __repr__(self) -> str:
        return f"<LoginLog(id={self.id}, user_id={self.user_id}, ip={self.ip_address}, success={self.success})>"
