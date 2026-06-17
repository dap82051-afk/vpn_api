from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
import sqlite3
import uuid
import os
from datetime import datetime

app = FastAPI(title="VPN API", description="Управление VPN-клиентами")

# --- Конфигурация ---
DB_PATH = "/root/vpn_api/vpn.db"
ADMIN_API_KEY = "vpn_super_secret_key_12345"  # Заменить на надёжный ключ

# --- Модели данных для запросов ---
class UserCreate(BaseModel):
    name: str

class UserResponse(BaseModel):
    id: int
    name: str
    uuid: str
    config: str
    created_at: str

# --- Подключение к БД ---
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

# --- Инициализация БД ---
def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            uuid TEXT UNIQUE NOT NULL,
            config TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

init_db()

# --- Генерация конфига для пользователя ---
def generate_user_config(user_id: str) -> str:
    """Генерирует VLESS-ссылку для нового пользователя"""
    template = f"vless://{user_id}@78.17.106.190:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=uPgu3CJVJkpEZAHE_642cuJQvLOjgLYi49SFvqTvrWU&type=tcp&headerType=none#MyVPN"
    return template

# --- Эндпоинты ---

@app.get("/")
def read_root():
    return {"message": "VPN API is running"}

@app.post("/users", response_model=UserResponse)
def create_user(user: UserCreate, x_api_key: str = Header(...)):
    """Создаёт нового пользователя и генерирует для него конфиг"""
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    
    user_uuid = str(uuid.uuid4())
    config = generate_user_config(user_uuid)
    created_at = datetime.now().isoformat()
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, uuid, config, created_at) VALUES (?, ?, ?, ?)",
        (user.name, user_uuid, config, created_at)
    )
    conn.commit()
    user_id = cursor.lastrowid
    conn.close()
    
    return {
        "id": user_id,
        "name": user.name,
        "uuid": user_uuid,
        "config": config,
        "created_at": created_at
    }

@app.get("/users", response_model=list[UserResponse])
def list_users(x_api_key: str = Header(...)):
    """Возвращает список всех пользователей"""
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    
    conn = get_db()
    rows = conn.execute("SELECT id, name, uuid, config, created_at FROM users ORDER BY id DESC").fetchall()
    conn.close()
    
    return [
        {
            "id": row["id"],
            "name": row["name"],
            "uuid": row["uuid"],
            "config": row["config"],
            "created_at": row["created_at"]
        }
        for row in rows
    ]

@app.get("/config/{user_id}")
def get_config(user_id: int, x_api_key: str = Header(...)):
    """Возвращает конфиг для конкретного пользователя"""
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    
    conn = get_db()
    row = conn.execute("SELECT config FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    
    if not row:
        raise HTTPException(status_code=404, detail="Пользователь не найден")
    
    return {"config": row["config"]}

@app.delete("/users/{user_id}")
def delete_user(user_id: int, x_api_key: str = Header(...)):
    """Удаляет пользователя по ID"""
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")
    
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()
    
    return {"message": f"Пользователь {user_id} удалён"}
