from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlite3 import Connection
from .core.security import decode_token
from .main import get_db

# Настройка OAuth2 (будет искать токен в заголовке Authorization: Bearer <token>)
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

def get_current_user(token: str = Depends(oauth2_scheme), db: Connection = Depends(get_db)):
    """
    Зависимость для получения текущего пользователя из токена.
    Используется для защиты эндпоинтов.
    """
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    
    payload = decode_token(token)
    if payload is None:
        raise credentials_exception
    
    user_id = payload.get("sub")
    if user_id is None:
        raise credentials_exception
    
    cursor = db.cursor()
    user = cursor.execute(
        "SELECT id, email, full_name FROM users WHERE id = ?",
        (int(user_id),)
    ).fetchone()
    
    if user is None:
        raise credentials_exception
    
    return user
