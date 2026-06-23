import secrets
from datetime import datetime, timedelta

def generate_reset_token():
    """Генерирует уникальный токен для сброса пароля (32 символа)"""
    return secrets.token_urlsafe(32)

def get_reset_token_expires():
    """Возвращает время жизни токена (1 час)"""
    return (datetime.now() + timedelta(hours=1)).isoformat()

def is_token_valid(expires_at: str) -> bool:
    """Проверяет, не истёк ли токен"""
    if not expires_at:
        return False
    try:
        expires = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        return datetime.now() < expires
    except:
        return False
