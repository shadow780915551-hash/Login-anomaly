from sqlalchemy.orm import Session
from sqlalchemy import func, and_
from datetime import datetime, timedelta
from typing import Dict, Optional
import hashlib

from app.models import LoginLog, Device, User
from app.core.config import settings


class LoginMonitorService:
    """Service for monitoring logins and extracting security features."""
    
    @staticmethod
    def generate_device_id(user_agent: str, ip_address: str) -> str:
        """Generate a unique device identifier."""
        device_string = f"{user_agent}:{ip_address}"
        return hashlib.sha256(device_string.encode()).hexdigest()[:32]
    
    @staticmethod
    def parse_user_agent(user_agent: str) -> Dict[str, str]:
        """Parse user agent string to extract browser and OS information."""
        try:
            from user_agents import parse
            ua = parse(user_agent)
            return {
                "browser": ua.browser.family if ua.browser.family else "Unknown",
                "operating_system": ua.os.family if ua.os.family else "Unknown",
                "device_type": "Mobile" if ua.is_mobile else "Tablet" if ua.is_tablet else "Desktop"
            }
        except Exception:
            return {
                "browser": "Unknown",
                "operating_system": "Unknown",
                "device_type": "Unknown"
            }
    
    @staticmethod
    def get_failed_login_count(db: Session, user_id: int, ip_address: str, hours: int = 24) -> int:
        """Count failed login attempts for a user/IP in the given time window."""
        time_threshold = datetime.utcnow() - timedelta(hours=hours)
        
        failed_count = db.query(func.count(LoginLog.id)).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.ip_address == ip_address,
                LoginLog.success == False,
                LoginLog.created_at >= time_threshold
            )
        ).scalar()
        
        return failed_count or 0
    
    @staticmethod
    def get_login_frequency(db: Session, user_id: int, hours: int = 24) -> int:
        """Count total login attempts for a user in the given time window."""
        time_threshold = datetime.utcnow() - timedelta(hours=hours)
        
        frequency = db.query(func.count(LoginLog.id)).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.created_at >= time_threshold
            )
        ).scalar()
        
        return frequency or 0
    
    @staticmethod
    def is_new_device(db: Session, user_id: int, device_id: str) -> bool:
        """Check if the device is new for the user."""
        device = db.query(Device).filter(
            and_(
                Device.user_id == user_id,
                Device.device_id == device_id
            )
        ).first()
        
        return device is None
    
    @staticmethod
    def check_impossible_travel(
        db: Session, 
        user_id: int, 
        current_lat: Optional[float], 
        current_lon: Optional[float],
        current_time: datetime
    ) -> bool:
        """Check for impossible travel between consecutive logins."""
        if current_lat is None or current_lon is None:
            return False
        
        # Get last successful login with location
        last_login = db.query(LoginLog).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.latitude.isnot(None),
                LoginLog.longitude.isnot(None),
                LoginLog.success == True
            )
        ).order_by(LoginLog.created_at.desc()).first()
        
        if not last_login:
            return False
        
        # Calculate time difference in hours
        time_diff = (current_time - last_login.created_at).total_seconds() / 3600
        if time_diff <= 0:
            return False
        
        # Calculate distance using Haversine formula (simplified)
        from math import radians, cos, sin, asin, sqrt
        
        def haversine(lon1, lat1, lon2, lat2):
            """Calculate distance between two points in km."""
            lon1, lat1, lon2, lat2 = map(radians, [lon1, lat1, lon2, lat2])
            dlon = lon2 - lon1
            dlat = lat2 - lat1
            a = sin(dlat/2)**2 + cos(lat1) * cos(lat2) * sin(dlon/2)**2
            c = 2 * asin(sqrt(a))
            km = 6371 * c
            return km
        
        distance = haversine(
            last_login.longitude, last_login.latitude,
            current_lon, current_lat
        )
        
        # Calculate speed in km/h
        speed = distance / time_diff
        
        # Flag as impossible if speed exceeds threshold
        return speed > settings.IMPOSSIBLE_TRAVEL_THRESHOLD_KMH
    
    @staticmethod
    def is_unusual_country(db: Session, user_id: int, country: Optional[str]) -> bool:
        """Check if the country is unusual for the user."""
        if not country:
            return False
        
        # Get most common countries for the user
        country_counts = db.query(
            LoginLog.country,
            func.count(LoginLog.id).label('count')
        ).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.country.isnot(None),
                LoginLog.success == True
            )
        ).group_by(LoginLog.country).order_by(
            func.count(LoginLog.id).desc()
        ).limit(3).all()
        
        if not country_counts:
            return False
        
        common_countries = [c[0] for c in country_counts]
        return country not in common_countries
    
    @staticmethod
    def is_unusual_ip(db: Session, user_id: int, ip_address: str) -> bool:
        """Check if the IP address is unusual for the user."""
        # Get most common IPs for the user
        ip_counts = db.query(
            LoginLog.ip_address,
            func.count(LoginLog.id).label('count')
        ).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.success == True
            )
        ).group_by(LoginLog.ip_address).order_by(
            func.count(LoginLog.id).desc()
        ).limit(5).all()
        
        if not ip_counts:
            return False
        
        common_ips = [ip[0] for ip in ip_counts]
        return ip_address not in common_ips
    
    @staticmethod
    def extract_features(
        db: Session,
        user_id: int,
        ip_address: str,
        user_agent: Optional[str],
        country: Optional[str],
        city: Optional[str],
        latitude: Optional[float],
        longitude: Optional[float],
        device_id: Optional[str]
    ) -> Dict:
        """Extract all security features for a login attempt."""
        current_time = datetime.utcnow()
        
        # Parse user agent
        ua_info = LoginMonitorService.parse_user_agent(user_agent or "")
        
        # Generate device ID if not provided
        if not device_id:
            device_id = LoginMonitorService.generate_device_id(user_agent or "", ip_address)
        
        features = {
            "failed_login_count": LoginMonitorService.get_failed_login_count(db, user_id, ip_address),
            "login_hour": current_time.hour,
            "login_frequency": LoginMonitorService.get_login_frequency(db, user_id),
            "is_new_device": LoginMonitorService.is_new_device(db, user_id, device_id),
            "impossible_travel": LoginMonitorService.check_impossible_travel(
                db, user_id, latitude, longitude, current_time
            ),
            "unusual_country": LoginMonitorService.is_unusual_country(db, user_id, country),
            "unusual_ip": LoginMonitorService.is_unusual_ip(db, user_id, ip_address),
            "browser": ua_info["browser"],
            "operating_system": ua_info["operating_system"],
            "device_type": ua_info["device_type"],
            "device_id": device_id
        }
        
        return features
    
    @staticmethod
    def record_device(db: Session, user_id: int, device_id: str, browser: str, os: str, device_type: str):
        """Record or update device information."""
        device = db.query(Device).filter(
            and_(
                Device.user_id == user_id,
                Device.device_id == device_id
            )
        ).first()
        
        if device:
            # Update last seen
            device.last_seen = datetime.utcnow()
            device.browser = browser
            device.operating_system = os
            device.device_type = device_type
        else:
            # Create new device record
            device = Device(
                user_id=user_id,
                device_id=device_id,
                browser=browser,
                operating_system=os,
                device_type=device_type
            )
            db.add(device)
        
        db.commit()
