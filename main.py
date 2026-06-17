from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
import sqlite3
import uuid
import os
import json
import subprocess
from datetime import datetime
from dotenv import load_dotenv

# Загружаем переменные окружения из .env файла
load_dotenv()

app = FastAPI(title="VPN API", description="Управление VPN-клиентами")

# --- Конфигурация из .env ---
ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "vpn_super_secret_key_12345")
DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
XRAY_CONFIG_PATH = "/usr/local/etc/xray/config.json"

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
def generate_user_config(user_uuid: str) -> str:
    """Генерирует VLESS-ссылку для нового пользователя"""
    template = f"vless://{user_uuid}@vpn4friends.duckdns.org:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=uPgu3CJVJkpEZAHE_642cuJQvLOjgLYi49SFvqTvrWU&type=tcp&headerType=none#MyVPN"
    return template

# --- Работа с Xray ---
def add_client_to_xray(uuid: str):
    """Добавляет нового клиента в конфиг Xray"""
    try:
        with open(XRAY_CONFIG_PATH, "r") as f:
            config = json.load(f)

        # Находим первый inbound с протоколом vless
        added = False
        for inbound in config.get("inbounds", []):
            if inbound.get("protocol") == "vless":
                clients = inbound.get("settings", {}).get("clients", [])
                # Проверяем, есть ли уже такой uuid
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
    """Перезагружает Xray"""
    try:
        subprocess.run(["systemctl", "reload", "xray"], check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        raise Exception(f"Ошибка перезагрузки Xray: {e.stderr.decode()}")

# --- Эндпоинты ---

@app.get("/")
def read_root():
    return {"message": "VPN API is running"}

@app.post("/users", response_model=UserResponse)
def create_user(user: UserCreate, x_api_key: str = Header(...)):
    """Создаёт нового пользователя и генерирует для него конфиг"""
    # Проверка API-ключа
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")

    # Генерируем данные пользователя
    user_uuid = str(uuid.uuid4())
    config = generate_user_config(user_uuid)
    created_at = datetime.now().isoformat()

    # Сохраняем в БД
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO users (name, uuid, config, created_at) VALUES (?, ?, ?, ?)",
        (user.name, user_uuid, config, created_at)
    )
    conn.commit()
    user_id = cursor.lastrowid
    conn.close()

    # Добавляем клиента в Xray
    try:
        add_client_to_xray(user_uuid)
        reload_xray()
    except Exception as e:
        # Откатываем создание пользователя, если Xray не удался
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
    """Удаляет пользователя по ID (из БД и из Xray)"""
    if x_api_key != ADMIN_API_KEY:
        raise HTTPException(status_code=403, detail="Неверный API-ключ")

    # Получаем uuid пользователя перед удалением
    conn = get_db()
    row = conn.execute("SELECT uuid FROM users WHERE id = ?", (user_id,)).fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=404, detail="Пользователь не найден")

    user_uuid = row["uuid"]

    # Удаляем из БД
    conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()

    # Удаляем клиента из Xray
    try:
        remove_client_from_xray(user_uuid)
        reload_xray()
    except Exception as e:
        # Если удаление из Xray не удалось, логируем ошибку, но пользователь из БД уже удалён
        print(f"Ошибка удаления клиента из Xray: {e}")

    return {"message": f"Пользователь {user_id} удалён"}

def remove_client_from_xray(uuid: str):
    """Удаляет клиента из конфига Xray по uuid"""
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
