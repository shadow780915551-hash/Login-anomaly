from sqlalchemy.orm import Session
from sqlalchemy import and_, func
from datetime import datetime, timedelta
from typing import Dict

from app.models import LoginLog
from app.core.config import settings


class RuleEngine:
    """Rule-based security checks for login anomaly detection."""
    
    @staticmethod
    def check_impossible_travel(
        db: Session,
        user_id: int,
        current_lat: float,
        current_lon: float,
        current_time: datetime
    ) -> bool:
        """Check for impossible travel between consecutive logins."""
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
        
        # Calculate distance using Haversine formula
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
        
        return speed > settings.IMPOSSIBLE_TRAVEL_THRESHOLD_KMH
    
    @staticmethod
    def check_new_device(db: Session, user_id: int, device_id: str) -> bool:
        """Check if the device is new for the user."""
        from app.models import Device
        
        device = db.query(Device).filter(
            and_(
                Device.user_id == user_id,
                Device.device_id == device_id
            )
        ).first()
        
        return device is None
    
    @staticmethod
    def check_brute_force(db: Session, user_id: int, ip_address: str) -> bool:
        """Check for brute force attack patterns."""
        time_threshold = datetime.utcnow() - timedelta(minutes=settings.BRUTE_FORCE_WINDOW_MINUTES)
        
        failed_attempts = db.query(func.count(LoginLog.id)).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.ip_address == ip_address,
                LoginLog.success == False,
                LoginLog.created_at >= time_threshold
            )
        ).scalar()
        
        return (failed_attempts or 0) >= settings.MAX_FAILED_ATTEMPTS
    
    @staticmethod
    def check_multiple_failed(db: Session, user_id: int, ip_address: str) -> bool:
        """Check for multiple failed login attempts."""
        time_threshold = datetime.utcnow() - timedelta(hours=1)
        
        failed_count = db.query(func.count(LoginLog.id)).filter(
            and_(
                LoginLog.user_id == user_id,
                LoginLog.ip_address == ip_address,
                LoginLog.success == False,
                LoginLog.created_at >= time_threshold
            )
        ).scalar()
        
        return (failed_count or 0) >= 3
    
    @staticmethod
    def check_different_country(db: Session, user_id: int, country: str) -> bool:
        """Check if login is from a different country than usual."""
        if not country:
            return False
        
        # Get most common country for the user
        country_result = db.query(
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
        ).first()
        
        if not country_result:
            return False
        
        usual_country = country_result[0]
        return country != usual_country
    
    @staticmethod
    def evaluate_all_rules(
        db: Session,
        user_id: int,
        ip_address: str,
        device_id: str,
        country: str,
        latitude: float,
        longitude: float
    ) -> Dict[str, bool]:
        """Evaluate all security rules and return flags."""
        current_time = datetime.utcnow()
        
        flags = {
            'impossible_travel': RuleEngine.check_impossible_travel(
                db, user_id, latitude, longitude, current_time
            ) if latitude and longitude else False,
            'new_device': RuleEngine.check_new_device(db, user_id, device_id),
            'brute_force': RuleEngine.check_brute_force(db, user_id, ip_address),
            'multiple_failed': RuleEngine.check_multiple_failed(db, user_id, ip_address),
            'different_country': RuleEngine.check_different_country(db, user_id, country)
        }
        
        return flags
    
    @staticmethod
    def calculate_risk_score(flags: Dict[str, bool]) -> float:
        """Calculate overall risk score based on rule flags."""
        weights = {
            'impossible_travel': 0.4,
            'brute_force': 0.3,
            'different_country': 0.15,
            'new_device': 0.1,
            'multiple_failed': 0.05
        }
        
        score = 0.0
        for flag, weight in weights.items():
            if flags.get(flag, False):
                score += weight
        
        return min(score, 1.0)
