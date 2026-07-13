from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    """Application settings and configuration."""
    
    # Application
    APP_NAME: str = "Login Anomaly Detection System"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    
    # Security
    SECRET_KEY: str = "your-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    
    # Database
    DATABASE_URL: str = "sqlite:///./login_anomaly.db"
    
    # ML Settings
    ISOLATION_FOREST_CONTAMINATION: float = 0.1
    ISOLATION_FOREST_N_ESTIMATORS: int = 100
    ANOMALY_THRESHOLD: float = 0.5
    
    # Rule Engine Settings
    MAX_FAILED_ATTEMPTS: int = 5
    IMPOSSIBLE_TRAVEL_THRESHOLD_KMH: float = 1000  # km/h
    BRUTE_FORCE_WINDOW_MINUTES: int = 15
    
    # CORS
    BACKEND_CORS_ORIGINS: list = ["http://localhost:3000", "http://localhost:8501"]
    
    class Config:
        env_file = ".env"
        case_sensitive = True


settings = Settings()
