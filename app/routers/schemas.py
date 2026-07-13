from pydantic import BaseModel, EmailStr, Field
from typing import Optional
from datetime import datetime


class UserRegister(BaseModel):
    """Schema for user registration."""
    email: EmailStr
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=8, max_length=72)


class UserLogin(BaseModel):
    """Schema for user login."""
    email: EmailStr
    password: str


class Token(BaseModel):
    """Schema for JWT token response."""
    access_token: str
    token_type: str = "bearer"


class TokenData(BaseModel):
    """Schema for token data."""
    user_id: Optional[int] = None
    email: Optional[str] = None


class UserResponse(BaseModel):
    """Schema for user response."""
    id: int
    email: str
    username: str
    is_active: bool
    is_admin: bool
    created_at: datetime
    
    class Config:
        from_attributes = True


class LoginLogCreate(BaseModel):
    """Schema for creating a login log."""
    user_id: int
    ip_address: str
    user_agent: Optional[str] = None
    browser: Optional[str] = None
    operating_system: Optional[str] = None
    device_type: Optional[str] = None
    device_id: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    success: bool = False
    failure_reason: Optional[str] = None


class LoginLogResponse(BaseModel):
    """Schema for login log response."""
    id: int
    user_id: int
    ip_address: str
    browser: Optional[str]
    operating_system: Optional[str]
    country: Optional[str]
    city: Optional[str]
    success: bool
    anomaly_score: Optional[float]
    risk_level: Optional[str]
    flag_impossible_travel: bool
    flag_new_device: bool
    flag_brute_force: bool
    flag_multiple_failed: bool
    flag_different_country: bool
    created_at: datetime
    
    class Config:
        from_attributes = True


class PredictionRequest(BaseModel):
    """Schema for anomaly prediction request."""
    user_id: int
    ip_address: str
    user_agent: Optional[str] = None
    browser: Optional[str] = None
    operating_system: Optional[str] = None
    device_type: Optional[str] = None
    device_id: Optional[str] = None
    country: Optional[str] = None
    city: Optional[str] = None
    latitude: Optional[float] = None
    longitude: Optional[float] = None


class PredictionResponse(BaseModel):
    """Schema for anomaly prediction response."""
    anomaly_score: float
    risk_level: str
    features: dict
    rule_flags: dict
