#!/usr/bin/env python3
"""
Скрипт для отправки уведомлений пользователям об истечении подписки.
Запускать через cron ежедневно.
"""

import sqlite3
import os
from datetime import datetime, timedelta
from dotenv import load_dotenv
from email_utils import send_subscription_warning

load_dotenv()

DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
NOTIFY_DAYS = [3, 1, 0]  # за 3 дня, за 1 день, сегодня

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def get_users_expiring_soon(days_threshold: int):
    """
    Получает пользователей, у которых срок истекает через days_threshold дней
    """
    conn = get_db()
    target_date = (datetime.now() + timedelta(days=days_threshold)).date()
    
    users = conn.execute("""
        SELECT id, name, email, expires_at
        FROM users
        WHERE email IS NOT NULL AND email != ''
          AND date(expires_at) = date(?)
          AND is_active = 1
    """, (target_date.isoformat(),)).fetchall()
    
    conn.close()
    return users

def get_all_users_with_email():
    """
    Получает всех пользователей у которых есть email (для теста)
    """
    conn = get_db()
    users = conn.execute("""
        SELECT id, name, email, expires_at
        FROM users
        WHERE email IS NOT NULL AND email != ''
          AND is_active = 1
    """).fetchall()
    conn.close()
    return users

def main():
    """
    Основная функция
    """
    print(f"🔄 Проверка истекающих подписок... {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    
    total_sent = 0
    
    for days in NOTIFY_DAYS:
        users = get_users_expiring_soon(days)
        if not users:
            print(f"ℹ️ Нет пользователей с истечением через {days} дней")
            continue
        
        for user in users:
            name = user["name"] or "Пользователь"
            expires_at = user["expires_at"][:10] if user["expires_at"] else "неизвестно"
            
            success = send_subscription_warning(user["email"], name, days, expires_at)
            if success:
                total_sent += 1
    
    print(f"✅ Готово! Отправлено {total_sent} уведомлений.")

if __name__ == "__main__":
    main()
