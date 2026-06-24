from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlite3 import Connection
from datetime import datetime
from pydantic import BaseModel, Field
import httpx
import uuid

from core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    create_refresh_token,
    decode_token
)
from core.config import settings
from schemas.token import Token, RefreshRequest
from utils.db import get_db
from utils.xray import generate_user_config, add_client_to_xray, reload_xray
from reset_utils import generate_reset_token, get_reset_token_expires, is_token_valid
from email_utils import send_email
from logging_config import logger
from rate_limiter import limiter

router = APIRouter(prefix="/auth", tags=["authentication"])

# ==================== МОДЕЛИ ДЛЯ АВТОРИЗАЦИИ ====================

class UserAuthCreate(BaseModel):
    email: str
    password: str = Field(..., min_length=8, description="Пароль должен содержать минимум 8 символов")
    full_name: str

class UserAuthResponse(BaseModel):
    id: int
    email: str
    full_name: str

class GoogleAuthRequest(BaseModel):
    code: str
    redirect_uri: str

class VKAuthRequest(BaseModel):
    code: str
    redirect_uri: str = "https://vpn4friends.duckdns.org:8443/auth/vk/callback"

class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str = Field(..., min_length=8, description="Новый пароль должен содержать минимум 8 символов")

# ==================== РЕГИСТРАЦИЯ И ЛОГИН ====================

@router.post(
    "/register",
    response_model=UserAuthResponse,
    summary="Регистрация нового пользователя",
    description="Создаёт нового пользователя с email и паролем. Пароль должен содержать минимум 8 символов, одну заглавную букву и одну цифру.",
    responses={
        200: {"description": "Пользователь успешно создан"},
        400: {"description": "Email уже зарегистрирован или неверные данные"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("5/minute")
def register(request: Request, user_data: UserAuthCreate, db: Connection = Depends(get_db)):
    cursor = db.cursor()
    existing = cursor.execute("SELECT id FROM users WHERE email = ?", (user_data.email,)).fetchone()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")
    
    hashed_password = get_password_hash(user_data.password)
    user_uuid = str(uuid.uuid4())
    config = generate_user_config(user_uuid)
    
    cursor.execute(
        """INSERT INTO users (name, uuid, config, email, hashed_password, full_name, created_at, is_active)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (user_data.full_name, user_uuid, config, user_data.email, hashed_password, user_data.full_name, datetime.now().isoformat(), 1)
    )
    db.commit()
    user_id = cursor.lastrowid
    
    try:
        add_client_to_xray(user_uuid)
        reload_xray()
    except Exception as e:
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        db.commit()
        raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
    
    return {"id": user_id, "email": user_data.email, "full_name": user_data.full_name}

@router.post(
    "/login",
    response_model=Token,
    summary="Вход в систему",
    description="Аутентификация по email и паролю. Возвращает Access и Refresh токены.",
    responses={
        200: {"description": "Успешный вход", "model": Token},
        401: {"description": "Неверный email или пароль"},
        429: {"description": "Слишком много попыток (лимит 3/мин)"}
    }
)
@limiter.limit("3/minute")
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Connection = Depends(get_db)):
    cursor = db.cursor()
    user = cursor.execute(
        "SELECT id, email, hashed_password, full_name FROM users WHERE email = ?",
        (form_data.username,)
    ).fetchone()
    
    if not user or not verify_password(form_data.password, user["hashed_password"]):
        logger.warning(f"Неудачная попытка входа для {form_data.username} с IP {request.client.host}")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    
    access_token = create_access_token(data={"sub": str(user["id"])})
    refresh_token = create_refresh_token(data={"sub": str(user["id"])})
    logger.info(f"✅ Успешный вход: {user['email']} (ID: {user['id']})")
    return {"access_token": access_token, "refresh_token": refresh_token, "token_type": "bearer"}

@router.post(
    "/refresh",
    response_model=Token,
    summary="Обновление Access-токена",
    description="Получение нового Access-токена с помощью Refresh-токена.",
    responses={
        200: {"description": "Новый Access-токен получен"},
        401: {"description": "Неверный или истёкший Refresh-токен"}
    }
)
def refresh_token(request: Request, refresh_request: RefreshRequest, db: Connection = Depends(get_db)):
    payload = decode_token(refresh_request.refresh_token)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    cursor = db.cursor()
    user = cursor.execute("SELECT id FROM users WHERE id = ?", (int(user_id),)).fetchone()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    new_access_token = create_access_token(data={"sub": str(user["id"])})
    return {"access_token": new_access_token, "refresh_token": refresh_request.refresh_token, "token_type": "bearer"}

# ==================== GOOGLE OAUTH ====================

@router.post(
    "/google",
    response_model=Token,
    summary="Вход через Google",
    description="Аутентификация через Google OAuth. Принимает код авторизации и возвращает JWT-токены.",
    responses={
        200: {"description": "Успешный вход через Google", "model": Token},
        400: {"description": "Ошибка обмена кода или получения данных"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("5/minute")
async def google_auth(request: Request, google_request: GoogleAuthRequest, db: Connection = Depends(get_db)):
    async with httpx.AsyncClient() as client:
        token_response = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": google_request.code,
                "client_id": settings.GOOGLE_CLIENT_ID,
                "client_secret": settings.GOOGLE_CLIENT_SECRET,
                "redirect_uri": google_request.redirect_uri,
                "grant_type": "authorization_code"
            }
        )
        if token_response.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Ошибка обмена кода: {token_response.text}")
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise HTTPException(status_code=400, detail="Не получен access_token")
    
    async with httpx.AsyncClient() as client:
        userinfo_response = await client.get(
            "https://www.googleapis.com/oauth2/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"}
        )
        if userinfo_response.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Ошибка получения данных: {userinfo_response.text}")
        userinfo = userinfo_response.json()
        email = userinfo.get("email")
        name = userinfo.get("name", email.split("@")[0])
        google_id = userinfo.get("id")
        if not email:
            raise HTTPException(status_code=400, detail="Не получен email пользователя")
    
    cursor = db.cursor()
    user = cursor.execute("SELECT id, email, full_name FROM users WHERE google_id = ?", (google_id,)).fetchone()
    if not user:
        user = cursor.execute("SELECT id, email, full_name FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        user_uuid = str(uuid.uuid4())
        config = generate_user_config(user_uuid)
        cursor.execute(
            """INSERT INTO users (name, uuid, config, email, full_name, google_id, created_at, is_active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (name, user_uuid, config, email, name, google_id, datetime.now().isoformat(), 1)
        )
        db.commit()
        user_id = cursor.lastrowid
        try:
            add_client_to_xray(user_uuid)
            reload_xray()
        except Exception as e:
            cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
            db.commit()
            raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
        user = {"id": user_id, "email": email, "full_name": name}
    else:
        if user["google_id"] is None or user["google_id"] != google_id:
            cursor.execute("UPDATE users SET google_id = ? WHERE id = ?", (google_id, user["id"]))
            db.commit()
    
    access_token_jwt = create_access_token(data={"sub": str(user["id"])})
    refresh_token_jwt = create_refresh_token(data={"sub": str(user["id"])})
    return {"access_token": access_token_jwt, "refresh_token": refresh_token_jwt, "token_type": "bearer"}

# ==================== VK OAUTH ====================

@router.post(
    "/vk",
    response_model=Token,
    summary="Вход через VK",
    description="Аутентификация через VK OAuth. Принимает код авторизации и возвращает JWT-токены.",
    responses={
        200: {"description": "Успешный вход через VK", "model": Token},
        400: {"description": "Ошибка обмена кода или получения данных"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("5/minute")
async def vk_auth(request: Request, vk_request: VKAuthRequest, db: Connection = Depends(get_db)):
    async with httpx.AsyncClient() as client:
        token_response = await client.get(
            "https://oauth.vk.com/access_token",
            params={
                "client_id": settings.VK_CLIENT_ID,
                "client_secret": settings.VK_CLIENT_SECRET,
                "code": vk_request.code,
                "redirect_uri": vk_request.redirect_uri
            }
        )
        if token_response.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Ошибка обмена кода: {token_response.text}")
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        user_id = token_data.get("user_id")
        email = token_data.get("email")
        if not access_token or not user_id:
            raise HTTPException(status_code=400, detail="Не получены access_token или user_id")
    
    async with httpx.AsyncClient() as client:
        userinfo_response = await client.get(
            "https://api.vk.com/method/users.get",
            params={
                "user_ids": user_id,
                "fields": "first_name,last_name",
                "access_token": access_token,
                "v": "5.131"
            }
        )
        if userinfo_response.status_code != 200:
            raise HTTPException(status_code=400, detail=f"Ошибка получения данных: {userinfo_response.text}")
        userinfo = userinfo_response.json()
        if "response" not in userinfo or not userinfo["response"]:
            raise HTTPException(status_code=400, detail="Не получены данные пользователя")
        user_data = userinfo["response"][0]
        first_name = user_data.get("first_name", "")
        last_name = user_data.get("last_name", "")
        full_name = f"{first_name} {last_name}".strip() or f"VK_{user_id}"
    
    cursor = db.cursor()
    user = cursor.execute("SELECT id, email, full_name FROM users WHERE vk_id = ?", (str(user_id),)).fetchone()
    if not user and email:
        user = cursor.execute("SELECT id, email, full_name FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        user_uuid = str(uuid.uuid4())
        config = generate_user_config(user_uuid)
        cursor.execute(
            """INSERT INTO users (name, uuid, config, email, full_name, vk_id, created_at, is_active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (full_name, user_uuid, config, email or f"vk_{user_id}@vk.com", full_name, str(user_id), datetime.now().isoformat(), 1)
        )
        db.commit()
        user_id_db = cursor.lastrowid
        try:
            add_client_to_xray(user_uuid)
            reload_xray()
        except Exception as e:
            cursor.execute("DELETE FROM users WHERE id = ?", (user_id_db,))
            db.commit()
            raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
        user = {"id": user_id_db, "email": email or f"vk_{user_id}@vk.com", "full_name": full_name}
    else:
        if not user["vk_id"] or user["vk_id"] != str(user_id):
            cursor.execute("UPDATE users SET vk_id = ? WHERE id = ?", (str(user_id), user["id"]))
            db.commit()
    
    access_token_jwt = create_access_token(data={"sub": str(user["id"])})
    refresh_token_jwt = create_refresh_token(data={"sub": str(user["id"])})
    return {"access_token": access_token_jwt, "refresh_token": refresh_token_jwt, "token_type": "bearer"}

# ==================== СБРОС ПАРОЛЯ ====================

@router.post(
    "/request-reset",
    summary="Запрос на сброс пароля",
    description="Отправляет на почту ссылку для сброса пароля. Ссылка действительна 1 час.",
    responses={
        200: {"description": "Ссылка отправлена (или email не найден)"},
        429: {"description": "Слишком много запросов (лимит 3/мин)"}
    }
)
@limiter.limit("3/minute")
async def request_reset(request: Request, email: str, db: Connection = Depends(get_db)):
    cursor = db.cursor()
    user = cursor.execute("SELECT id, email FROM users WHERE email = ?", (email,)).fetchone()
    if not user:
        logger.info(f"Запрос сброса для несуществующего email: {email}")
        return {"message": "Если этот email зарегистрирован, мы отправили ссылку для сброса пароля"}
    
    token = generate_reset_token()
    expires = get_reset_token_expires()
    cursor.execute("UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?", (token, expires, user["id"]))
    db.commit()
    
    reset_link = f"https://vpn4friends.duckdns.org:8443/reset-password?token={token}"
    body = f"""
Здравствуйте!

Вы запросили сброс пароля для вашего аккаунта в VPN Service.

Перейдите по ссылке, чтобы установить новый пароль:
{reset_link}

Ссылка действительна в течение 1 часа.

Если вы не запрашивали сброс пароля, просто проигнорируйте это письмо.

С уважением,
VPN Service
"""
    send_email(email, "🔐 Сброс пароля для VPN Service", body)
    logger.info(f"Ссылка для сброса пароля отправлена на {email}")
    return {"message": "Если этот email зарегистрирован, мы отправили ссылку для сброса пароля"}

@router.post(
    "/reset-password",
    summary="Сброс пароля по токену",
    description="Устанавливает новый пароль по токену из ссылки.",
    responses={
        200: {"description": "Пароль успешно изменён"},
        400: {"description": "Неверный или истёкший токен"}
    }
)
@limiter.limit("3/minute")
async def reset_password(request: Request, reset_data: ResetPasswordRequest, db: Connection = Depends(get_db)):
    cursor = db.cursor()
    user = cursor.execute("SELECT id, reset_token, reset_token_expires FROM users WHERE reset_token = ?", (reset_data.token,)).fetchone()
    if not user:
        raise HTTPException(status_code=400, detail="Неверный или устаревший токен")
    if not is_token_valid(user["reset_token_expires"]):
        raise HTTPException(status_code=400, detail="Токен истёк. Запросите сброс заново.")
    
    hashed_password = get_password_hash(reset_data.new_password)
    cursor.execute(
        "UPDATE users SET hashed_password = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?",
        (hashed_password, user["id"])
    )
    db.commit()
    logger.info(f"Пароль успешно сброшен для пользователя {user['id']}")
    return {"message": "Пароль успешно изменён. Теперь вы можете войти с новым паролем."}
