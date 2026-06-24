import sqlite3
import os

DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")

def get_db():
    """Создаёт новое соединение с БД для каждого запроса"""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn
