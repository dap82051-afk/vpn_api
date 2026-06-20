from fastapi import FastAPI, HTTPException, Header, Request
from pydantic import BaseModel
import sqlite3
import uuid
import os
import json
import subprocess
import secrets
import requests
import base64
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="VPN API", description="Управление VPN-клиентами")

ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "vpn_super_secret_key_12345")
DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
XRAY_CONFIG_PATH = "/usr/local/etc/xray/config.json"

# === НАСТРОЙКИ ЮKASSA ===
SHOP_ID = "1390170"
SECRET_KEY = "test_drQaaHmruhlqncTGX3v93XPP8vWY9pcMejEPaqTra7I"
YOOKASSA_API_URL = "https://api.yookassa.ru/v3/payments"

class UserCreate(BaseModel):
    name: str
    expires_in: int = None

class UserResponse(BaseModel):
    id: int
    name: str
    uuid: str
    config: str
    created_at: str
    expires_at: str | None = None

class RegisterRequest(BaseModel):
    token: str

class PaymentCreate(BaseModel):
    user_id: int
    amount: float = 100.00
    days: int = 30
    description: str = "VPN подписка"

class PaymentResponse(BaseModel):
    payment_id: str
    confirmation_url: str
    status: str

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()

    # Проверяем существующие колонки
    cursor = conn.execute("PRAGMA table_info(users)")
    columns = [row["name"] for row in cursor.fetchall()]

    # Добавляем колонки если их нет (без UNIQUE)
    if "token" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN token TEXT")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_token ON users(token)")

    if "is_active" not in columns:
        conn.execute("ALTER TABLE users ADD COLUMN is_active INTEGER DEFAULT 0")

    # Создаём таблицу если её нет
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            uuid TEXT UNIQUE NOT NULL,
            config TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            token TEXT,
            is_active INTEGER DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

init_db()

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
    """Возвращает заголовок для аутентификации в ЮKassa"""
    auth_str = f"{SHOP_ID}:{SECRET_KEY}"
    auth_bytes = auth_str.encode('ascii')
    base64_bytes = base64.b64encode(auth_bytes)
    base64_auth = base64_bytes.decode('ascii')
    return f"Basic {base64_auth}"

def create_yookassa_payment(amount: float, description: str, user_id: int, days: int):
    """Создаёт платёж в ЮKassa"""
    idempotence_key = str(uuid.uuid4())
    
    payload = {
        "amount": {
            "value": str(amount),
            "currency": "RUB"
        },
        "payment_method_data": {
            "type": "bank_card"
        },
        "confirmation": {
            "type": "redirect",
            "return_url": f"https://vpn4friends.duckdns.org/payment/success?user_id={user_id}&days={days}"
        },
        "description": description,
        "metadata": {
            "user_id": str(user_id),
            "days": str(days)
        }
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
    """Продлевает подписку пользователя"""
    conn = get_db()
    user = conn.execute(
        "SELECT expires_at FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    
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
    
    conn.execute(
        "UPDATE users SET expires_at = ? WHERE id = ?",
        (new_expires, user_id)
    )
    conn.commit()
    conn.close()
    
    return {"user_id": user_id, "expires_at": new_expires, "days": days}

@app.get("/")
def read_root():
    return {"message": "VPN API is running"}

@app.post("/users", response_model=UserResponse)
def create_user(user: UserCreate, x_api_key: str = Header(...)):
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
def list_users(x_api_key: str = Header(...)):
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")

    conn = get_db()
    rows = conn.execute("SELECT id, name, uuid, config, created_at, expires_at FROM users ORDER BY id DESC").fetchall()
    conn.close()
    return [dict(row) for row in rows]

@app.get("/config/{user_id}")
def get_config(user_id: int, x_api_key: str = Header(...)):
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
def delete_user(user_id: int, x_api_key: str = Header(...)):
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
def extend_user(user_id: int, days: int, x_api_key: str = Header(...)):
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
def generate_link(name: str, days: int = 30, x_api_key: str = Header(...)):
    """Генерация пригласительной ссылки для нового пользователя"""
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
def register_user(request: RegisterRequest):
    """Регистрация пользователя по токену из ссылки"""
    token = request.token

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

    conn.execute(
        "UPDATE users SET is_active = 1 WHERE id = ?",
        (user["id"],)
    )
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
def check_token(token: str):
    """Проверка валидности токена перед регистрацией"""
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

    return {
        "valid": True,
        "name": user["name"],
        "expires_at": user["expires_at"]
    }

# ==================== API ДЛЯ МОБИЛЬНОГО ПРИЛОЖЕНИЯ ====================

@app.post("/app/register")
async def app_register(name: str, token: str):
    """
    Регистрация пользователя через мобильное приложение.
    Пользователь вводит токен из пригласительной ссылки.
    """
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

    conn.execute(
        "UPDATE users SET is_active = 1 WHERE id = ?",
        (user["id"],)
    )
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
async def app_status(user_id: int):
    """
    Проверка статуса подписки пользователя.
    Возвращает: active, expired, days_left, expires_at
    """
    conn = get_db()
    user = conn.execute(
        "SELECT name, expires_at, is_active FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()
    conn.close()

    if not user:
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    if user["is_active"] == 0:
        return {
            "user_id": user_id,
            "name": user["name"],
            "status": "inactive",
            "message": "Пользователь не активирован"
        }

    expires_at = user["expires_at"]
    now = datetime.now()

    if expires_at is None:
        return {
            "user_id": user_id,
            "name": user["name"],
            "status": "permanent",
            "expires_at": None,
            "days_left": None,
            "message": "Бессрочный доступ"
        }

    try:
        dt = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        if dt > now:
            days_left = (dt - now).days
            return {
                "user_id": user_id,
                "name": user["name"],
                "status": "active",
                "expires_at": expires_at,
                "days_left": days_left,
                "message": f"Доступ активен. Осталось {days_left} дней"
            }
        else:
            return {
                "user_id": user_id,
                "name": user["name"],
                "status": "expired",
                "expires_at": expires_at,
                "days_left": 0,
                "message": "Доступ истёк. Продлите подписку."
            }
    except:
        return {
            "user_id": user_id,
            "name": user["name"],
            "status": "error",
            "message": "Ошибка проверки срока"
        }

@app.get("/app/config/{user_id}")
async def app_config(user_id: int):
    """
    Получение VLESS-конфига для приложения.
    """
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

    return {
        "config": user["config"],
        "message": "Конфиг получен"
    }

@app.post("/app/extend/{user_id}")
async def app_extend(user_id: int, days: int = 30):
    """
    Продление подписки (будет использоваться после оплаты).
    """
    result = extend_user_subscription(user_id, days)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result

# ==================== ПЛАТЕЖИ (ЮKASSA) ====================

@app.post("/api/payment/create", response_model=PaymentResponse)
async def create_payment(payment: PaymentCreate):
    """Создание платежа для пользователя"""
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
    """Обработка уведомлений от ЮKassa"""
    try:
        body = await request.json()
        print(f"Webhook received: {json.dumps(body, indent=2)}")
        
        # Проверяем событие
        event = body.get("event")
        if event == "payment.succeeded":
            payment_data = body.get("object", {})
            payment_id = payment_data.get("id")
            metadata = payment_data.get("metadata", {})
            user_id = metadata.get("user_id")
            days = int(metadata.get("days", 30))
            
            if user_id:
                # Продлеваем подписку
                result = extend_user_subscription(int(user_id), days)
                print(f"✅ Платёж {payment_id} успешен! Продлена подписка для user {user_id} на {days} дней")
            else:
                print(f"⚠️ Не найден user_id в метаданных")
        
        return {"status": "ok"}
    except Exception as e:
        print(f"❌ Ошибка обработки webhook: {e}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/payment/success")
async def payment_success(user_id: int, days: int = 30):
    """Страница успешной оплаты (return_url)"""
    return {
        "message": "✅ Оплата прошла успешно!",
        "user_id": user_id,
        "days": days,
        "status": "Подписка продлена"
    }
