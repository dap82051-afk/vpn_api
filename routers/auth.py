from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlite3 import Connection
import sqlite3
from datetime import datetime

from ..core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
    decode_token
)
from ..schemas.user import UserCreate, UserResponse
from ..schemas.token import Token, RefreshRequest
from ..main import get_db  # будет импортировать из main

router = APIRouter(prefix="/auth", tags=["authentication"])

@router.post("/register", response_model=UserResponse)
def register(user_data: UserCreate, db: Connection = Depends(get_db)):
    """Регистрация нового пользователя"""
    
    # Проверяем, существует ли пользователь с таким email
    cursor = db.cursor()
    existing = cursor.execute(
        "SELECT id FROM users WHERE email = ?", 
        (user_data.email,)
    ).fetchone()
    
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email already registered"
        )
    
    # Хешируем пароль
    hashed_password = get_password_hash(user_data.password)
    
    # Создаём пользователя
    cursor.execute(
        """INSERT INTO users (email, hashed_password, full_name, created_at, is_active)
           VALUES (?, ?, ?, ?, ?)""",
        (user_data.email, hashed_password, user_data.full_name, datetime.now().isoformat(), 1)
    )
    db.commit()
    user_id = cursor.lastrowid
    
    # Возвращаем данные пользователя (без пароля)
    return {
        "id": user_id,
        "email": user_data.email,
        "full_name": user_data.full_name
    }

@router.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Connection = Depends(get_db)):
    """
    Аутентификация пользователя.
    Возвращает Access и Refresh токены.
    """
    cursor = db.cursor()
    user = cursor.execute(
        "SELECT id, email, hashed_password, full_name FROM users WHERE email = ?",
        (form_data.username,)
    ).fetchone()
    
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    # Создаём токены
    access_token = create_access_token(data={"sub": str(user["id"])})
    refresh_token = create_refresh_token(data={"sub": str(user["id"])})
    
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer"
    }

@router.post("/refresh", response_model=Token)
def refresh_token(request: RefreshRequest, db: Connection = Depends(get_db)):
    """Обновление Access-токена с помощью Refresh-токена"""
    
    payload = decode_token(request.refresh_token)
    if payload is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token"
        )
    
    # Проверяем, существует ли пользователь
    cursor = db.cursor()
    user = cursor.execute(
        "SELECT id FROM users WHERE id = ?", 
        (int(user_id),)
    ).fetchone()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found"
        )
    
    # Создаём новый Access-токен
    new_access_token = create_access_token(data={"sub": str(user["id"])})
    
    return {
        "access_token": new_access_token,
        "refresh_token": request.refresh_token,
        "token_type": "bearer"
    }
