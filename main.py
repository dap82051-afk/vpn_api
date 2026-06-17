from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel
import sqlite3
import uuid
import os
import json
import subprocess
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

app = FastAPI(title="VPN API", description="Управление VPN-клиентами")

ADMIN_API_KEY = os.getenv("ADMIN_API_KEY", "vpn_super_secret_key_12345")
DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
XRAY_CONFIG_PATH = "/usr/local/etc/xray/config.json"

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

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            uuid TEXT UNIQUE NOT NULL,
            config TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT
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
