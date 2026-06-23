from fastapi import FastAPI, HTTPException, Header, Request, Depends, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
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

# === ИМПОРТЫ ДЛЯ СБРОСА ПАРОЛЯ ===
from reset_utils import generate_reset_token, get_reset_token_expires, is_token_valid
from email_utils import send_email

load_dotenv()

app = FastAPI(title="VPN API", description="Управление VPN-клиентами")

# === RATE LIMITING ===
app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
app.state.limiter = limiter
app.add_middleware(SlowAPIMiddleware)

# === MIDDLEWARE ДЛЯ ЛОГИРОВАНИЯ ЗАПРОСОВ ===
@app.middleware("http")
async def log_requests(request: Request, call_next):
    start_time = time.time()
    client_ip = request.client.host if request.client else "unknown"
    logger.info(f"→ {request.method} {request.url.path} from {client_ip}")
    
    try:
        response = await call_next(request)
    except Exception as e:
        logger.error(f"❌ Ошибка при обработке запроса: {e}", exc_info=True)
        raise
    
    duration = time.time() - start_time
    logger.info(f"← {request.method} {request.url.path} → {response.status_code} ({duration:.3f}s)")
    return response

# === НАСТРОЙКИ ===
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "vpn_super_secret_key_12345")
DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
XRAY_CONFIG_PATH = "/usr/local/etc/xray/config.json"

# === НАСТРОЙКИ JWT ===
SECRET_KEY = os.getenv("JWT_SECRET_KEY", "vpn_super_secret_jwt_key_change_in_production_2026")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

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

# ==================== МОДЕЛИ (УЛУЧШЕННЫЕ) ====================

class UserCreate(BaseModel):
    """Создание пользователя админом"""
    name: Annotated[str, Field(min_length=2, max_length=100, description="Имя пользователя")]
    expires_in: Optional[int] = Field(None, ge=1, le=365, description="Срок подписки в днях (от 1 до 365)")

    model_config = ConfigDict(str_strip_whitespace=True)

class UserResponse(BaseModel):
    """Ответ с данными пользователя"""
    id: int
    name: str
    uuid: str
    config: str
    created_at: str
    expires_at: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)

class RegisterRequest(BaseModel):
    """Запрос на регистрацию по токену"""
    token: Annotated[str, Field(min_length=10, description="Токен приглашения")]

    model_config = ConfigDict(str_strip_whitespace=True)

class PaymentCreate(BaseModel):
    """Создание платежа"""
    user_id: int = Field(gt=0, description="ID пользователя")
    amount: float = Field(100.00, gt=0, le=100000, description="Сумма платежа")
    days: int = Field(30, ge=1, le=365, description="Количество дней подписки")
    description: str = Field("VPN подписка", min_length=3, max_length=200, description="Описание платежа")

    model_config = ConfigDict(str_strip_whitespace=True)

class PaymentResponse(BaseModel):
    """Ответ при создании платежа"""
    payment_id: str
    confirmation_url: str
    status: str

class UserAuthCreate(BaseModel):
    """Регистрация по email/паролю"""
    email: EmailStr = Field(description="Email пользователя")
    password: Annotated[str, Field(min_length=8, max_length=100, description="Пароль (минимум 8 символов)")]
    full_name: Annotated[str, Field(min_length=2, max_length=100, description="Полное имя")]

    @field_validator('password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        """Проверка сложности пароля"""
        if not any(c.isdigit() for c in v):
            raise ValueError('Пароль должен содержать хотя бы одну цифру')
        if not any(c.isupper() for c in v):
            raise ValueError('Пароль должен содержать хотя бы одну заглавную букву')
        return v

    model_config = ConfigDict(str_strip_whitespace=True)

class UserAuthResponse(BaseModel):
    """Ответ при регистрации"""
    id: int
    email: EmailStr
    full_name: str

    model_config = ConfigDict(from_attributes=True)

class TokenResponse(BaseModel):
    """Ответ с JWT-токенами"""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class RefreshRequest(BaseModel):
    """Запрос на обновление токена"""
    refresh_token: str

class GoogleAuthRequest(BaseModel):
    """Запрос на вход через Google"""
    code: str = Field(description="Код авторизации от Google")
    redirect_uri: str = Field(description="Redirect URI, зарегистрированный в Google Cloud")

class VKAuthRequest(BaseModel):
    """Запрос на вход через VK"""
    code: str = Field(description="Код авторизации от VK")
    redirect_uri: str = "https://vpn4friends.duckdns.org:8443/auth/vk/callback"

class ResetPasswordRequest(BaseModel):
    """Запрос на сброс пароля"""
    token: str = Field(description="Токен сброса пароля")
    new_password: Annotated[str, Field(min_length=8, max_length=100, description="Новый пароль")]

    @field_validator('new_password')
    @classmethod
    def validate_password(cls, v: str) -> str:
        if not any(c.isdigit() for c in v):
            raise ValueError('Пароль должен содержать хотя бы одну цифру')
        if not any(c.isupper() for c in v):
            raise ValueError('Пароль должен содержать хотя бы одну заглавную букву')
        return v

    model_config = ConfigDict(str_strip_whitespace=True)

# === ФУНКЦИИ БД ===
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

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
    user = conn.execute(
        "SELECT id, email, full_name FROM users WHERE id = ?",
        (int(user_id),)
    ).fetchone()
    conn.close()
    if user is None:
        raise credentials_exception
    return user

# === ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ===
def generate_user_config(user_uuid: str) -> str:
    return f"vless://{user_uuid}@vpn4friends.duckdns.org:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=uPgu3CJVJkpEZAHE_642cuJQvLOjgLYi49SFvqTvrWU&type=tcp&headerType=none#MyVPN"

def add_client_to_xray(uuid: str):
    try:
        with open(XRAY_CONFIG_PATH, "r") as f:
            config = json.load(f)
        added = False
        for inbound in config.get("inbounds", []):
            if inbound.get("protocol") == "vless":
                clients = inbound.get("settings", {}).get("clients", [])
                if not any(c.get("id") == uuid for c in clients):
                    clients.append({"id": uuid, "flow": "xtls-rprx-vision"})
                    inbound["settings"]["clients"] = clients
                    added = True
                    break
        if not added:
            raise Exception("Не найден inbound с протоколом vless")
        with open(XRAY_CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        raise Exception(f"Ошибка добавления клиента в Xray: {str(e)}")

def reload_xray():
    try:
        subprocess.run(["systemctl", "restart", "xray"], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        raise Exception(f"Ошибка перезапуска Xray: {e.stderr.decode()}")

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

# ==================== ЭНДПОИНТЫ АВТОРИЗАЦИИ ====================

@app.post("/auth/register", response_model=UserAuthResponse)
@limiter.limit("5/minute")
def auth_register(request: Request, user_data: UserAuthCreate):
    conn = get_db()
    cursor = conn.cursor()
    existing = cursor.execute("SELECT id FROM users WHERE email = ?", (user_data.email,)).fetchone()
    if existing:
        conn.close()
        raise HTTPException(status_code=400, detail="Email already registered")
    hashed_password = get_password_hash(user_data.password)
    user_uuid = str(uuid.uuid4())
    config = generate_user_config(user_uuid)
    cursor.execute(
        """INSERT INTO users (name, uuid, config, email, hashed_password, full_name, created_at, is_active)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        (user_data.full_name, user_uuid, config, user_data.email, hashed_password, user_data.full_name, datetime.now().isoformat(), 1)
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
        raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
    return {"id": user_id, "email": user_data.email, "full_name": user_data.full_name}

@app.post("/auth/login", response_model=TokenResponse)
@limiter.limit("3/minute")
def auth_login(request: Request, form_data: OAuth2PasswordRequestForm = Depends()):
    try:
        conn = get_db()
        user = conn.execute(
            "SELECT id, email, hashed_password, full_name FROM users WHERE email = ?",
            (form_data.username,)
        ).fetchone()
        conn.close()
        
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
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Ошибка в /auth/login: {e}", exc_info=True)
        raise

@app.post("/auth/refresh", response_model=TokenResponse)
def auth_refresh(request: Request, refresh_request: RefreshRequest):
    payload = decode_token(refresh_request.refresh_token)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    user_id = payload.get("sub")
    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid refresh token")
    conn = get_db()
    user = conn.execute("SELECT id FROM users WHERE id = ?", (int(user_id),)).fetchone()
    conn.close()
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    new_access_token = create_access_token(data={"sub": str(user["id"])})
    return {"access_token": new_access_token, "refresh_token": refresh_request.refresh_token, "token_type": "bearer"}

# ==================== GOOGLE OAUTH ====================

@app.post("/auth/google", response_model=TokenResponse)
@limiter.limit("5/minute")
async def auth_google(request: Request, google_request: GoogleAuthRequest):
    async with httpx.AsyncClient() as client:
        token_response = await client.post(
            GOOGLE_TOKEN_URL,
            data={
                "code": google_request.code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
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
            GOOGLE_USERINFO_URL,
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
    
    conn = get_db()
    cursor = conn.cursor()
    user = cursor.execute(
        "SELECT id, email, full_name FROM users WHERE google_id = ?",
        (google_id,)
    ).fetchone()
    if not user:
        user = cursor.execute(
            "SELECT id, email, full_name FROM users WHERE email = ?",
            (email,)
        ).fetchone()
    if not user:
        user_uuid = str(uuid.uuid4())
        config = generate_user_config(user_uuid)
        created_at = datetime.now().isoformat()
        cursor.execute(
            """INSERT INTO users (name, uuid, config, email, full_name, google_id, created_at, is_active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (name, user_uuid, config, email, name, google_id, created_at, 1)
        )
        conn.commit()
        user_id = cursor.lastrowid
        try:
            add_client_to_xray(user_uuid)
            reload_xray()
        except Exception as e:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            conn.close()
            raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
        user = {"id": user_id, "email": email, "full_name": name}
    else:
        if user["google_id"] is None or user["google_id"] != google_id:
            cursor.execute(
                "UPDATE users SET google_id = ? WHERE id = ?",
                (google_id, user["id"])
            )
            conn.commit()
    conn.close()
    
    access_token_jwt = create_access_token(data={"sub": str(user["id"])})
    refresh_token_jwt = create_refresh_token(data={"sub": str(user["id"])})
    return {
        "access_token": access_token_jwt,
        "refresh_token": refresh_token_jwt,
        "token_type": "bearer"
    }

@app.get("/auth/google/callback")
async def google_callback(request: Request, code: str):
    async with httpx.AsyncClient() as client:
        token_response = await client.post(
            "https://oauth2.googleapis.com/token",
            data={
                "code": code,
                "client_id": GOOGLE_CLIENT_ID,
                "client_secret": GOOGLE_CLIENT_SECRET,
                "redirect_uri": "https://vpn4friends.duckdns.org:8443/auth/google/callback",
                "grant_type": "authorization_code"
            }
        )
        if token_response.status_code != 200:
            return {"error": "Ошибка обмена кода", "details": token_response.text}
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        if not access_token:
            return {"error": "Не получен access_token"}
    
    async with httpx.AsyncClient() as client:
        userinfo_response = await client.get(
            "https://www.googleapis.com/oauth2/v1/userinfo",
            headers={"Authorization": f"Bearer {access_token}"}
        )
        if userinfo_response.status_code != 200:
            return {"error": "Ошибка получения данных", "details": userinfo_response.text}
        userinfo = userinfo_response.json()
        email = userinfo.get("email")
        name = userinfo.get("name", email.split("@")[0])
        google_id = userinfo.get("id")
    
    conn = get_db()
    cursor = conn.cursor()
    user = cursor.execute(
        "SELECT id, email, full_name FROM users WHERE google_id = ?",
        (google_id,)
    ).fetchone()
    if not user:
        user = cursor.execute(
            "SELECT id, email, full_name FROM users WHERE email = ?",
            (email,)
        ).fetchone()
    if not user:
        user_uuid = str(uuid.uuid4())
        config = generate_user_config(user_uuid)
        created_at = datetime.now().isoformat()
        cursor.execute(
            """INSERT INTO users (name, uuid, config, email, full_name, google_id, created_at, is_active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (name, user_uuid, config, email, name, google_id, created_at, 1)
        )
        conn.commit()
        user_id = cursor.lastrowid
        try:
            add_client_to_xray(user_uuid)
            reload_xray()
        except Exception as e:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
            conn.commit()
            conn.close()
            return {"error": f"Ошибка добавления в Xray: {str(e)}"}
        user = {"id": user_id, "email": email, "full_name": name}
    else:
        if user["google_id"] is None or user["google_id"] != google_id:
            cursor.execute(
                "UPDATE users SET google_id = ? WHERE id = ?",
                (google_id, user["id"])
            )
            conn.commit()
    conn.close()
    
    access_token_jwt = create_access_token(data={"sub": str(user["id"])})
    refresh_token_jwt = create_refresh_token(data={"sub": str(user["id"])})
    
    return f"""
    <html>
        <body>
            <h1>✅ Вход через Google выполнен!</h1>
            <p>Email: {email}</p>
            <p>Имя: {name}</p>
            <p>Ваши токены:</p>
            <pre>Access Token: {access_token_jwt}</pre>
            <pre>Refresh Token: {refresh_token_jwt}</pre>
            <p>Вы можете закрыть это окно.</p>
        </body>
    </html>
    """

# ==================== VK OAUTH ====================

@app.post("/auth/vk", response_model=TokenResponse)
@limiter.limit("5/minute")
async def auth_vk(request: Request, vk_request: VKAuthRequest):
    async with httpx.AsyncClient() as client:
        token_response = await client.get(
            VK_TOKEN_URL,
            params={
                "client_id": VK_CLIENT_ID,
                "client_secret": VK_CLIENT_SECRET,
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
            VK_USERINFO_URL,
            params={
                "user_ids": user_id,
                "fields": "first_name,last_name",
                "access_token": access_token,
                "v": VK_API_VERSION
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
    
    conn = get_db()
    cursor = conn.cursor()
    
    user = cursor.execute(
        "SELECT id, email, full_name FROM users WHERE vk_id = ?",
        (str(user_id),)
    ).fetchone()
    
    if not user and email:
        user = cursor.execute(
            "SELECT id, email, full_name FROM users WHERE email = ?",
            (email,)
        ).fetchone()
    
    if not user:
        user_uuid = str(uuid.uuid4())
        config = generate_user_config(user_uuid)
        created_at = datetime.now().isoformat()
        
        cursor.execute(
            """INSERT INTO users (name, uuid, config, email, full_name, vk_id, created_at, is_active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (full_name, user_uuid, config, email or f"vk_{user_id}@vk.com", full_name, str(user_id), created_at, 1)
        )
        conn.commit()
        user_id_db = cursor.lastrowid
        
        try:
            add_client_to_xray(user_uuid)
            reload_xray()
        except Exception as e:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id_db,))
            conn.commit()
            conn.close()
            raise HTTPException(status_code=500, detail=f"Ошибка добавления в Xray: {str(e)}")
        
        user = {"id": user_id_db, "email": email or f"vk_{user_id}@vk.com", "full_name": full_name}
    else:
        if not user["vk_id"] or user["vk_id"] != str(user_id):
            cursor.execute(
                "UPDATE users SET vk_id = ? WHERE id = ?",
                (str(user_id), user["id"])
            )
            conn.commit()
    
    conn.close()
    
    access_token_jwt = create_access_token(data={"sub": str(user["id"])})
    refresh_token_jwt = create_refresh_token(data={"sub": str(user["id"])})
    
    return {
        "access_token": access_token_jwt,
        "refresh_token": refresh_token_jwt,
        "token_type": "bearer"
    }

@app.get("/auth/vk/callback")
async def vk_callback(request: Request, code: str):
    async with httpx.AsyncClient() as client:
        token_response = await client.get(
            VK_TOKEN_URL,
            params={
                "client_id": VK_CLIENT_ID,
                "client_secret": VK_CLIENT_SECRET,
                "code": code,
                "redirect_uri": "https://vpn4friends.duckdns.org:8443/auth/vk/callback"
            }
        )
        if token_response.status_code != 200:
            return {"error": "Ошибка обмена кода", "details": token_response.text}
        token_data = token_response.json()
        access_token = token_data.get("access_token")
        user_id = token_data.get("user_id")
        email = token_data.get("email")
        if not access_token or not user_id:
            return {"error": "Не получены access_token или user_id"}
    
    async with httpx.AsyncClient() as client:
        userinfo_response = await client.get(
            VK_USERINFO_URL,
            params={
                "user_ids": user_id,
                "fields": "first_name,last_name",
                "access_token": access_token,
                "v": VK_API_VERSION
            }
        )
        if userinfo_response.status_code != 200:
            return {"error": "Ошибка получения данных", "details": userinfo_response.text}
        userinfo = userinfo_response.json()
        if "response" not in userinfo or not userinfo["response"]:
            return {"error": "Не получены данные пользователя"}
        user_data = userinfo["response"][0]
        first_name = user_data.get("first_name", "")
        last_name = user_data.get("last_name", "")
        full_name = f"{first_name} {last_name}".strip() or f"VK_{user_id}"
    
    conn = get_db()
    cursor = conn.cursor()
    
    user = cursor.execute(
        "SELECT id, email, full_name FROM users WHERE vk_id = ?",
        (str(user_id),)
    ).fetchone()
    
    if not user and email:
        user = cursor.execute(
            "SELECT id, email, full_name FROM users WHERE email = ?",
            (email,)
        ).fetchone()
    
    if not user:
        user_uuid = str(uuid.uuid4())
        config = generate_user_config(user_uuid)
        created_at = datetime.now().isoformat()
        
        cursor.execute(
            """INSERT INTO users (name, uuid, config, email, full_name, vk_id, created_at, is_active)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (full_name, user_uuid, config, email or f"vk_{user_id}@vk.com", full_name, str(user_id), created_at, 1)
        )
        conn.commit()
        user_id_db = cursor.lastrowid
        
        try:
            add_client_to_xray(user_uuid)
            reload_xray()
        except Exception as e:
            conn.execute("DELETE FROM users WHERE id = ?", (user_id_db,))
            conn.commit()
            conn.close()
            return {"error": f"Ошибка добавления в Xray: {str(e)}"}
        
        user = {"id": user_id_db, "email": email or f"vk_{user_id}@vk.com", "full_name": full_name}
    else:
        if not user["vk_id"] or user["vk_id"] != str(user_id):
            cursor.execute(
                "UPDATE users SET vk_id = ? WHERE id = ?",
                (str(user_id), user["id"])
            )
            conn.commit()
    
    conn.close()
    
    access_token_jwt = create_access_token(data={"sub": str(user["id"])})
    refresh_token_jwt = create_refresh_token(data={"sub": str(user["id"])})
    
    return f"""
    <html>
        <body>
            <h1>✅ Вход через VK выполнен!</h1>
            <p>VK ID: {user_id}</p>
            <p>Имя: {full_name}</p>
            <p>Email: {email or 'не получен'}</p>
            <p>Ваши токены:</p>
            <pre>Access Token: {access_token_jwt}</pre>
            <pre>Refresh Token: {refresh_token_jwt}</pre>
            <p>Вы можете закрыть это окно.</p>
        </body>
    </html>
    """

# ==================== СБРОС ПАРОЛЯ ====================

@app.post("/auth/request-reset")
@limiter.limit("3/minute")
async def request_reset(request: Request, email: str):
    """Запрос на сброс пароля. Отправляет ссылку на почту."""
    
    conn = get_db()
    user = conn.execute(
        "SELECT id, email FROM users WHERE email = ?",
        (email,)
    ).fetchone()
    conn.close()
    
    if not user:
        logger.info(f"Запрос сброса для несуществующего email: {email}")
        return {"message": "Если этот email зарегистрирован, мы отправили ссылку для сброса пароля"}
    
    token = generate_reset_token()
    expires = get_reset_token_expires()
    
    conn = get_db()
    conn.execute(
        "UPDATE users SET reset_token = ?, reset_token_expires = ? WHERE id = ?",
        (token, expires, user["id"])
    )
    conn.commit()
    conn.close()
    
    reset_link = f"https://vpn4friends.duckdns.org:8443/reset-password?token={token}"
    
    subject = "🔐 Сброс пароля для VPN Service"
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
    
    send_email(email, subject, body)
    logger.info(f"Ссылка для сброса пароля отправлена на {email}")
    
    return {"message": "Если этот email зарегистрирован, мы отправили ссылку для сброса пароля"}

@app.post("/auth/reset-password")
@limiter.limit("3/minute")
async def reset_password(request: Request, reset_data: ResetPasswordRequest):
    """Сброс пароля по токену"""
    
    conn = get_db()
    user = conn.execute(
        "SELECT id, reset_token, reset_token_expires FROM users WHERE reset_token = ?",
        (reset_data.token,)
    ).fetchone()
    
    if not user:
        conn.close()
        raise HTTPException(status_code=400, detail="Неверный или устаревший токен")
    
    if not is_token_valid(user["reset_token_expires"]):
        conn.close()
        raise HTTPException(status_code=400, detail="Токен истёк. Запросите сброс заново.")
    
    hashed_password = get_password_hash(reset_data.new_password)
    
    conn.execute(
        "UPDATE users SET hashed_password = ?, reset_token = NULL, reset_token_expires = NULL WHERE id = ?",
        (hashed_password, user["id"])
    )
    conn.commit()
    conn.close()
    
    logger.info(f"Пароль успешно сброшен для пользователя {user['id']}")
    
    return {"message": "Пароль успешно изменён. Теперь вы можете войти с новым паролем."}

@app.get("/reset-password")
async def reset_password_page(token: str):
    """Страница для сброса пароля (для теста через браузер)"""
    return f"""
    <html>
        <head><title>Сброс пароля</title></head>
        <body>
            <h1>Сброс пароля</h1>
            <p>Токен: {token}</p>
            <form action="/auth/reset-password" method="post">
                <input type="hidden" name="token" value="{token}">
                <label>Новый пароль: <input type="password" name="new_password"></label>
                <button type="submit">Сбросить пароль</button>
            </form>
        </body>
    </html>
    """

# ==================== ОСТАЛЬНЫЕ ЭНДПОИНТЫ ====================

@app.get("/")
@limiter.limit("10/minute")
def read_root(request: Request):
    return {"message": "VPN API is running"}

@app.post("/users", response_model=UserResponse)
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

@app.get("/users", response_model=list[UserResponse])
@limiter.limit("10/minute")
def list_users(request: Request, x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    conn = get_db()
    rows = conn.execute("SELECT id, name, uuid, config, created_at, expires_at FROM users ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(row) for row in rows]

@app.get("/config/{user_id}")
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

@app.delete("/users/{user_id}")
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

def remove_client_from_xray(uuid: str):
    try:
        with open(XRAY_CONFIG_PATH, "r") as f:
            config = json.load(f)
        for inbound in config.get("inbounds", []):
            if inbound.get("protocol") == "vless":
                clients = inbound.get("settings", {}).get("clients", [])
                clients = [c for c in clients if c.get("id") != uuid]
                inbound["settings"]["clients"] = clients
                break
        with open(XRAY_CONFIG_PATH, "w") as f:
            json.dump(config, f, indent=2)
    except Exception as e:
        raise Exception(f"Ошибка удаления клиента из Xray: {str(e)}")

@app.post("/users/{user_id}/extend")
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

@app.post("/admin/generate-link")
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

@app.post("/register")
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

@app.get("/check-token/{token}")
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

@app.post("/app/register")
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

@app.get("/app/status/{user_id}")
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

@app.get("/app/config/{user_id}")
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

@app.post("/app/extend/{user_id}")
@limiter.limit("10/minute")
async def app_extend(request: Request, user_id: int, days: int = 30, current_user: dict = Depends(get_current_user)):
    if int(user_id) != current_user["id"]:
        raise HTTPException(status_code=403, detail="Access denied")
    result = extend_user_subscription(user_id, days)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result

# ==================== ПЛАТЕЖИ ====================

@app.post("/api/payment/create", response_model=PaymentResponse)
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

@app.post("/api/payment/webhook")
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

@app.get("/payment/success")
async def payment_success(request: Request, user_id: int, days: int = 30):
    return {
        "message": "✅ Оплата прошла успешно!",
        "user_id": user_id,
        "days": days,
        "status": "Подписка продлена"
    }
