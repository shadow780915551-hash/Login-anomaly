from sqlalchemy import Column, Integer, String, DateTime, Boolean
from sqlalchemy.sql import func
from app.database.base import Base


class Device(Base):
    """Device model for tracking known user devices."""
    
    __tablename__ = "devices"
    
    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, index=True, nullable=False)
    device_id = Column(String, unique=True, index=True, nullable=False)
    
    # Device information
    browser = Column(String)
    operating_system = Column(String)
    device_type = Column(String)
    
    # Trust status
    is_trusted = Column(Boolean, default=False)
    first_seen = Column(DateTime(timezone=True), server_default=func.now())
    last_seen = Column(DateTime(timezone=True), onupdate=func.now())
    
    def __repr__(self) -> str:
        return f"<Device(id={self.id}, device_id={self.device_id}, user_id={self.user_id})>"
