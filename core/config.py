import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    """Настройки приложения"""
    # JWT
    SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "vpn_super_secret_jwt_key_change_in_production_2026")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    
    # API
    ADMIN_API_KEY: str = os.getenv("ADMIN_API_KEY", "vpn_super_secret_key_12345")
    DB_PATH: str = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
    XRAY_CONFIG_PATH: str = "/usr/local/etc/xray/config.json"

settings = Settings()
