from app.routers.auth import router as auth_router
from app.routers.login_logs import router as login_logs_router
from app.routers.prediction import router as prediction_router

__all__ = ["auth_router", "login_logs_router", "prediction_router"]
