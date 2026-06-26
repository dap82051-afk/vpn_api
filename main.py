from fastapi import FastAPI, HTTPException, Header, Request, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, EmailStr, ConfigDict, field_validator, model_validator
from typing import Annotated, Optional
import sqlite3
import uuid
import os
import json
import subprocess
import secrets
import requests
import base64
import httpx
import time
from datetime import datetime, timedelta
from dotenv import load_dotenv
from jose import JWTError, jwt
from passlib.context import CryptContext

# === ИМПОРТЫ ДЛЯ RATE LIMITING И ЛОГИРОВАНИЯ ===
from rate_limiter import limiter, rate_limit_exceeded_handler
from slowapi.middleware import SlowAPIMiddleware
from slowapi.errors import RateLimitExceeded
from logging_config import logger

# === ИМПОРТЫ РОУТЕРОВ ===
from routers.auth import router as auth_router
from routers.admin import router as admin_router

# === ИМПОРТЫ ИЗ UTILS ===
from utils.db import get_db
from utils.xray import generate_user_config, add_client_to_xray, reload_xray, remove_client_from_xray

load_dotenv()

app = FastAPI(
    title="VPN API",
    description="API для управления VPN-сервисом. Поддерживает регистрацию, авторизацию (email, Google, VK), управление подписками, платежи через ЮKassa и интеграцию с Xray.",
    version="1.0.0",
    contact={
        "name": "VPN Service",
        "email": "dap82051@gmail.com",
    },
    license_info={
        "name": "MIT",
    },
    docs_url="/docs",
    redoc_url="/redoc",
)

# === БЕЗОПАСНОСТЬ ===
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["vpn4friends.duckdns.org", "localhost", "127.0.0.1"]
)

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response

# === CORS ===
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# === RATE LIMITING ===
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

# === MIDDLEWARE ДЛЯ ЛОГИРОВАНИЯ ЗАПРОСОВ С USER_ID ===
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    client_ip = request.client.host if request.client else "unknown"
    
    # Пытаемся извлечь user_id из JWT-токена
    user_id = "anonymous"
    auth_header = request.headers.get("Authorization")
    if auth_header and auth_header.startswith("Bearer "):
        token = auth_header.split(" ")[1]
        try:
            from core.security import decode_token
            payload = decode_token(token)
            if payload:
                user_id = payload.get("sub", "unknown")
        except Exception:
            pass  # Если токен невалидный, оставляем anonymous
    
    logger.info(f"→ {request.method} {request.url.path} from {client_ip} | user_id: {user_id}")
    
    try:
        response = await call_next(request)
    except Exception as e:
        logger.error(f"❌ Ошибка при обработке запроса: {e} | user_id: {user_id}", exc_info=True)
        raise
    
    duration = time.time() - start_time
    logger.info(f"← {request.method} {request.url.path} → {response.status_code} ({duration:.3f}s) | user_id: {user_id}")
    return response

# === ПОДКЛЮЧАЕМ РОУТЕРЫ ===
app.include_router(auth_router)
app.include_router(admin_router)

# === НАСТРОЙКИ ===
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "vpn_super_secret_key_12345")
DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
XRAY_CONFIG_PATH = "/usr/local/etc/xray/config.json"

# === НАСТРОЙКИ JWT ===
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "vpn_super_secret_jwt_key_change_in_production_2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 1  # 1 день вместо 7

# === НАСТРОЙКИ ЮKASSA ===
SHOP_ID = "1390170"
SECRET_KEY_YK = "test_drQaaHmruhlqncTGX3v93XPP8vWY9pcMejEPaqTra7I"
YOOKASSA_API_URL = "https://api.yookassa.ru/v3/payments"

# === НАСТРОЙКИ GOOGLE OAUTH ===
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID")
GOOGLE_CLIENT_SECRET = os.getenv("GOOGLE_CLIENT_SECRET")
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v1/userinfo"

# === НАСТРОЙКИ VK OAUTH ===
VK_CLIENT_ID = os.getenv("VK_CLIENT_ID")
VK_CLIENT_SECRET = os.getenv("VK_CLIENT_SECRET")
VK_TOKEN_URL = "https://oauth.vk.com/access_token"
VK_USERINFO_URL = "https://api.vk.com/method/users.get"
VK_API_VERSION = "5.131"

# === PWD CONTEXT ===
pwd_context = CryptContext(schemes=["sha256_crypt"], deprecated="auto")

# === OAUTH2 СХЕМА ===
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

# ==================== МОДЕЛИ ====================

class UserCreate(BaseModel):
    name: Annotated[str, Field(min_length=2, max_length=100)]
    expires_in: Optional[int] = Field(None, ge=1, le=365)

    model_config = ConfigDict(str_strip_whitespace=True)

class UserResponse(BaseModel):
    id: int
    name: str
    uuid: str
    config: str
    created_at: str
    expires_at: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)

class RegisterRequest(BaseModel):
    token: Annotated[str, Field(min_length=10)]

    model_config = ConfigDict(str_strip_whitespace=True)

class PaymentCreate(BaseModel):
    user_id: int = Field(gt=0)
    amount: float = Field(100.00, gt=0, le=100000)
    days: int = Field(30, ge=1, le=365)
    description: str = Field("VPN подписка", min_length=3, max_length=200)

    model_config = ConfigDict(str_strip_whitespace=True)

class PaymentResponse(BaseModel):
    payment_id: str
    confirmation_url: str
    status: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class RefreshRequest(BaseModel):
    refresh_token: str

# === ФУНКЦИИ БД ===
def init_db():
    conn = get_db()
    cursor = conn.execute("PRAGMA table_info(users)")
    columns = [row["name"] for row in cursor.fetchall()]

    if "token" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN token TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_token ON users(token)")

    if "is_active" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 0")

    if "email" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_email ON users(email)")

    if "hashed_password" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN hashed_password TEXT")

    if "full_name" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN full_name TEXT")

    if "google_id" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN google_id TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_google_id ON users(google_id)")

    if "vk_id" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN vk_id TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_vk_id ON users(vk_id)")

    if "reset_token" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN reset_token TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_reset_token ON users(reset_token)")

    if "reset_token_expires" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN reset_token_expires TEXT")

    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            uuid TEXT UNIQUE NOT NULL,
            config TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            token TEXT,
            is_active INTEGER DEFAULT 0,
            email TEXT,
            hashed_password TEXT,
            full_name TEXT,
            google_id TEXT,
            vk_id TEXT,
            reset_token TEXT,
            reset_token_expires TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# === JWT ФУНКЦИИ ===
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def create_refresh_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        return None

# === ЗАВИСИМОСТЬ ===
async def get_current_user(token: str = Depends(oauth2_scheme)):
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
    conn = get_db()
    user = conn.execute("SELECT id, email, full_name FROM users WHERE id = ?", (int(user_id),)).fetchone()
    conn.close()
    if user is None:
        raise credentials_exception
    return user

# === ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ===
def get_yookassa_auth_header():
    auth_str = f"{SHOP_ID}:{SECRET_KEY_YK}"
    auth_bytes = auth_str.encode('ascii')
    base64_bytes = base64.b64encode(auth_bytes)
    return f"Basic {base64_bytes.decode('ascii')}"

def create_yookassa_payment(amount: float, description: str, user_id: int, days: int):
    idempotence_key = str(uuid.uuid4())
    payload = {
        "amount": {"value": str(amount), "currency": "RUB"},
        "payment_method_data": {"type": "bank_card"},
        "confirmation": {
            "type": "redirect",
            "return_url": f"https://vpn4friends.duckdns.org/payment/success?user_id={user_id}&days={days}"
        },
        "description": description,
        "metadata": {"user_id": str(user_id), "days": str(days)}
    }
    headers = {
        "Authorization": get_yookassa_auth_header(),
        "Idempotence-Key": idempotence_key,
        "Content-Type": "application/json"
    }
    response = requests.post(YOOKASSA_API_URL, headers=headers, json=payload)
    if response.status_code != 200:
        raise Exception(f"Ошибка создания платежа: {response.text}")
    return response.json()

def extend_user_subscription(user_id: int, days: int):
    conn = get_db()
    user = conn.execute("SELECT expires_at FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        conn.close()
        return {"error": "Пользователь не найден"}
    now = datetime.now()
    if user["expires_at"] is None:
        new_expires = (now + timedelta(days=days)).isoformat()
    else:
        try:
            current_expires = datetime.fromisoformat(user["expires_at"].replace("Z", "+00:00"))
            if current_expires > now:
                new_expires = (current_expires + timedelta(days=days)).isoformat()
            else:
                new_expires = (now + timedelta(days=days)).isoformat()
        except:
            new_expires = (now + timedelta(days=days)).isoformat()
    conn.execute("UPDATE users SET expires_at = ? WHERE id = ?", (new_expires, user_id))
    conn.commit()
    conn.close()
    return {"user_id": user_id, "expires_at": new_expires, "days": days}

# ==================== ОСТАЛЬНЫЕ ЭНДПОИНТЫ ====================

@app.get(
    "/",
    summary="Проверка работоспособности API",
    description="Возвращает приветственное сообщение. Используется для проверки, что сервер запущен и отвечает.",
    responses={200: {"description": "API работает"}}
)
@limiter.limit("10/minute")
def read_root(request: Request):
    return {"message": "VPN API is running"}

@app.post(
    "/users",
    response_model=UserResponse,
    summary="Создание пользователя админом",
    description="Создаёт нового пользователя с указанным именем и сроком подписки. Требуется API-ключ в заголовке `x-api-key`.",
    responses={
        200: {"description": "Пользователь создан", "model": UserResponse},
        403: {"description": "Неверный API-ключ"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("10/minute")
def create_user(request: Request, user: UserCreate, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    user_uuid = str(uuid.uuid4())
    config = generate_user_config(user_uuid)
    created_at = datetime.now().isoformat()
    expires_at = None
    if user.expires_in is not None and user.expires_in > 0:
        expires_at = (datetime.now() + timedelta(days=user.expires_in)).isoformat()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, uuid, config, created_at, expires_at) VALUES (?, ?, ?, ?, ?)",
        (user.name, user_uuid, config, created_at, expires_at)
    )
    conn.commit()
    user_id = cursor.lastrowid
    conn.close()
    try:
        add_client_to_xray(user_uuid)
        reload_xray()
    except Exception as e:
        conn = get_db()
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        conn.commit()
        conn.close()
        raise HTTPException(status_code=500, detail=str(e))
    return {
        "id": user_id,
        "name": user.name,
        "uuid": user_uuid,
        "config": config,
        "created_at": created_at,
        "expires_at": expires_at
    }

@app.get(
    "/users",
    response_model=list[UserResponse],
    summary="Список всех пользователей",
    description="Возвращает список всех пользователей. Требуется API-ключ.",
    responses={
        200: {"description": "Список пользователей", "model": list[UserResponse]},
        403: {"description": "Неверный API-ключ"}
    }
)
@limiter.limit("10/minute")
def list_users(request: Request, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    conn = get_db()
    rows = conn.execute("SELECT id, name, uuid, config, created_at, expires_at FROM users ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(row) for row in rows]

@app.get(
    "/config/{user_id}",
    summary="Получение VLESS-конфига пользователя",
    description="Возвращает VLESS-конфиг для пользователя. Требуется API-ключ.",
    responses={
        200: {"description": "Конфиг получен"},
        403: {"description": "Доступ истёк или неверный ключ"},
        404: {"description": "Пользователь не найден"}
    }
)
@limiter.limit("10/minute")
def get_config(request: Request, user_id: int, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    conn = get_db()
    row = conn.execute("SELECT config, expires_at FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    if not row:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if row["expires_at"] is not None:
        expires_at = datetime.fromisoformat(row["expires_at"])
        if datetime.now() > expires_at:
            raise HTTPException(status_code=403, detail="Доступ истёк")
    return {"config": row["config"]}

@app.delete(
    "/users/{user_id}",
    summary="Удаление пользователя",
    description="Удаляет пользователя и его конфиг из Xray. Требуется API-ключ.",
    responses={
        200: {"description": "Пользователь удалён"},
        403: {"description": "Неверный API-ключ"},
        404: {"description": "Пользователь не найден"}
    }
)
@limiter.limit("10/minute")
def delete_user(request: Request, user_id: int, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    conn = get_db()
    row = conn.execute("SELECT uuid FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    user_uuid = row["uuid"]
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    try:
        remove_client_from_xray(user_uuid)
        reload_xray()
    except Exception as e:
        print(f"Ошибка удаления клиента из Xray: {e}")
    return {"message": f"Пользователь {user_id} удалён"}

@app.post(
    "/users/{user_id}/extend",
    summary="Продление подписки пользователя",
    description="Продлевает подписку пользователя на указанное количество дней. Требуется API-ключ.",
    responses={
        200: {"description": "Подписка продлена"},
        403: {"description": "Неверный API-ключ"},
        404: {"description": "Пользователь не найден"}
    }
)
@limiter.limit("10/minute")
def extend_user(request: Request, user_id: int, days: int, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    conn = get_db()
    row = conn.execute("SELECT expires_at FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    new_expires = (datetime.now() + timedelta(days=days)).isoformat()
    conn.execute("UPDATE users SET expires_at = ? WHERE id = ?", (new_expires, user_id))
    conn.commit()
    conn.close()
    return {"message": f"Доступ продлён до {new_expires}"}

# ==================== НОВЫЕ ЭНДПОИНТЫ ====================

@app.post(
    "/admin/generate-link",
    summary="Генерация пригласительной ссылки",
    description="Создаёт нового пользователя с токеном и генерирует пригласительную ссылку для активации. Требуется API-ключ.",
    responses={
        200: {"description": "Ссылка сгенерирована"},
        403: {"description": "Неверный API-ключ"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("10/minute")
def generate_link(request: Request, name: str, days: int = 30, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    token = secrets.token_urlsafe(16)
    user_uuid = str(uuid.uuid4())
    config = generate_user_config(user_uuid)
    created_at = datetime.now().isoformat()
    expires_at = (datetime.now() + timedelta(days=days)).isoformat()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, uuid, config, created_at, expires_at, token, is_active) VALUES (?, ?, ?, ?, ?, ?, 0)",
        (name, user_uuid, config, created_at, expires_at, token)
    )
    conn.commit()
    user_id = cursor.lastrowid
    conn.close()
    link = f"https://t.me/vpn4friends1_bot?start={token}"
    return {
        "user_id": user_id,
        "name": name,
        "token": token,
        "link": link,
        "expires_days": days
    }

@app.post(
    "/register",
    summary="Активация пользователя по токену",
    description="Активирует пользователя по токену из пригласительной ссылки. Возвращает VLESS-конфиг.",
    responses={
        200: {"description": "Пользователь активирован"},
        400: {"description": "Токен уже использован"},
        404: {"description": "Неверный или устаревший токен"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("10/minute")
def register_user(request: Request, register_request: RegisterRequest):
    token = register_request.token
    conn = get_db()
    user = conn.execute(
        "SELECT id, name, uuid, expires_at, is_active FROM users WHERE token = ?",
        (token,)
    ).fetchone()
    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="Неверный или устаревший токен")
    if user["is_active"] == 1:
        conn.close()
        raise HTTPException(status_code=400, detail="Пользователь уже активирован")
    conn.execute("UPDATE users SET is_active = 1 WHERE id = ?", (user["id"],))
    conn.commit()
    try:
        add_client_to_xray(user["uuid"])
        reload_xray()
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
    conn.close()
    return {
        "user_id": user["id"],
        "name": user["name"],
        "config": generate_user_config(user["uuid"]),
        "expires_at": user["expires_at"],
        "message": "✅ Пользователь активирован! Конфиг готов к использованию."
    }

@app.get(
    "/check-token/{token}",
    summary="Проверка валидности токена",
    description="Проверяет, существует ли токен и не был ли он уже использован.",
    responses={
        200: {"description": "Токен валидный"},
        400: {"description": "Токен уже использован"},
        404: {"description": "Токен не найден"}
    }
)
def check_token(request: Request, token: str):
    conn = get_db()
    user = conn.execute(
        "SELECT id, name, expires_at, is_active FROM users WHERE token = ?",
        (token,)
    ).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail="Токен не найден")
    if user["is_active"] == 1:
        raise HTTPException(status_code=400, detail="Токен уже использован")
    return {"valid": True, "name": user["name"], "expires_at": user["expires_at"]}

# ==================== API ДЛЯ МОБИЛЬНОГО ПРИЛОЖЕНИЯ ====================

@app.post(
    "/app/register",
    summary="Регистрация в мобильном приложении",
    description="Активирует пользователя по токену из пригласительной ссылки. Для мобильного приложения.",
    responses={
        200: {"description": "Пользователь активирован"},
        400: {"description": "Токен уже использован"},
        404: {"description": "Неверный или устаревший токен"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("10/minute")
async def app_register(request: Request, name: str, token: str):
    conn = get_db()
    user = conn.execute(
        "SELECT id, name, uuid, expires_at, is_active FROM users WHERE token = ?",
        (token,)
    ).fetchone()
    if not user:
        conn.close()
        raise HTTPException(status_code=404, detail="Неверный или устаревший токен")
    if user["is_active"] == 1:
        conn.close()
        raise HTTPException(status_code=400, detail="Пользователь уже активирован")
    conn.execute("UPDATE users SET is_active = 1 WHERE id = ?", (user["id"],))
    conn.commit()
    try:
        add_client_to_xray(user["uuid"])
        reload_xray()
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
    conn.close()
    return {
        "user_id": user["id"],
        "name": user["name"],
        "config": generate_user_config(user["uuid"]),
        "expires_at": user["expires_at"],
        "status": "active",
        "message": "✅ Пользователь активирован!"
    }

@app.get(
    "/app/status/{user_id}",
    summary="Статус подписки пользователя",
    description="Возвращает информацию о подписке: активна, истекла, бессрочная. Требуется JWT-токен.",
    responses={
        200: {"description": "Статус подписки"},
        403: {"description": "Доступ запрещён"},
        404: {"description": "Пользователь не найден"}
    }
)
@limiter.limit("10/minute")
async def app_status(request: Request, user_id: int, current_user: dict = Depends(get_current_user)):
    if int(user_id) != current_user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")
    conn = get_db()
    user = conn.execute(
        "SELECT name, expires_at, is_active FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if user["is_active"] == 0:
        return {"user_id": user_id, "name": user["name"], "status": "inactive", "message": "Пользователь не активирован"}
    expires_at = user["expires_at"]
    now = datetime.now()
    if expires_at is None:
        return {"user_id": user_id, "name": user["name"], "status": "permanent", "expires_at": None, "days_left": None, "message": "Бессрочный доступ"}
    try:
        dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if dt > now:
            days_left = (dt - now).days
            return {"user_id": user_id, "name": user["name"], "status": "active", "expires_at": expires_at, "days_left": days_left, "message": f"Доступ активен. Осталось {days_left} дней"}
        else:
            return {"user_id": user_id, "name": user["name"], "status": "expired", "expires_at": expires_at, "days_left": 0, "message": "Доступ истёк. Продлите подписку."}
    except:
        return {"user_id": user_id, "name": user["name"], "status": "error", "message": "Ошибка проверки срока"}

@app.get(
    "/app/config/{user_id}",
    summary="Получение VLESS-конфига в приложении",
    description="Возвращает VLESS-конфиг для подключения к VPN. Требуется JWT-токен.",
    responses={
        200: {"description": "Конфиг получен"},
        403: {"description": "Доступ запрещён или истёк"},
        404: {"description": "Пользователь не найден"}
    }
)
@limiter.limit("10/minute")
async def app_config(request: Request, user_id: int, current_user: dict = Depends(get_current_user)):
    if int(user_id) != current_user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")
    conn = get_db()
    user = conn.execute(
        "SELECT config, expires_at, is_active FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    if user["is_active"] == 0:
        raise HTTPException(status_code=403, detail="Пользователь не активирован")
    if user["expires_at"] is not None:
        try:
            expires_at = datetime.fromisoformat(user["expires_at"].replace("Z", "+00:00"))
            if datetime.now() > expires_at:
                raise HTTPException(status_code=403, detail="Доступ истёк")
        except:
            pass
    return {"config": user["config"], "message": "Конфиг получен"}

@app.post(
    "/app/extend/{user_id}",
    summary="Продление подписки в приложении",
    description="Продлевает подписку пользователя на указанное количество дней. Требуется JWT-токен.",
    responses={
        200: {"description": "Подписка продлена"},
        403: {"description": "Доступ запрещён"},
        404: {"description": "Пользователь не найден"}
    }
)
@limiter.limit("10/minute")
async def app_extend(request: Request, user_id: int, days: int = 30, current_user: dict = Depends(get_current_user)):
    if int(user_id) != current_user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")
    result = extend_user_subscription(user_id, days)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result

# ==================== ПЛАТЕЖИ ====================

@app.post(
    "/api/payment/create",
    response_model=PaymentResponse,
    summary="Создание платежа",
    description="Создаёт платёж в ЮKassa и возвращает ссылку для оплаты. Требуется JWT-токен.",
    responses={
        200: {"description": "Платёж создан", "model": PaymentResponse},
        403: {"description": "Доступ запрещён"},
        500: {"description": "Ошибка сервера"}
    }
)
@limiter.limit("10/minute")
async def create_payment(request: Request, payment: PaymentCreate, current_user: dict = Depends(get_current_user)):
    if int(payment.user_id) != current_user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")
    try:
        result = create_yookassa_payment(
            amount=payment.amount,
            description=payment.description,
            user_id=payment.user_id,
            days=payment.days
        )
        return {
            "payment_id": result["id"],
            "confirmation_url": result["confirmation"]["confirmation_url"],
            "status": result["status"]
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post(
    "/api/payment/webhook",
    summary="Webhook для уведомлений от ЮKassa",
    description="Обрабатывает уведомления от ЮKassa об успешных платежах. Публичный эндпоинт.",
    responses={
        200: {"description": "Уведомление обработано"},
        500: {"description": "Ошибка сервера"}
    }
)
async def payment_webhook(request: Request):
    try:
        body = await request.json()
        print(f"Webhook received: {json.dumps(body, indent=2)}")
        event = body.get("event")
        if event == "payment.succeeded":
            payment_data = body.get("object", {})
            payment_id = payment_data.get("id")
            metadata = payment_data.get("metadata", {})
            user_id = metadata.get("user_id")
            days = int(metadata.get("days", 30))
            if user_id:
                result = extend_user_subscription(int(user_id), days)
                print(f"✅ Платёж {payment_id} успешен! Продлена подписка для user {user_id} на {days} дней")
            else:
                print(f"⚠️ Не найден user_id в метаданных")
        return {"status": "ok"}
    except Exception as e:
        print(f"❌ Ошибка обработки webhook: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get(
    "/payment/success",
    summary="Страница успешной оплаты",
    description="Возвращает информацию об успешной оплате. Используется как return_url для ЮKassa.",
    responses={200: {"description": "Информация об оплате"}}
)
async def payment_success(request: Request, user_id: int, days: int = 30):
    return {
        "message": "✅ Оплата прошла успешно!",
        "user_id": user_id,
        "days": days,
        "status": "Подписка продлена"
    }
