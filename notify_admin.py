#!/usr/bin/env python3
"""
Скрипт для уведомления админа об истекающих подписках.
Запускать через cron ежедневно.
"""

import sqlite3
import os
import requests
from datetime import datetime, timedelta
from dotenv import load_dotenv

load_dotenv()

# === НАСТРОЙКИ ===
DB_PATH = os.getenv("DB_PATH", "/root/vpn_api/vpn.db")
BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")  # токен пользовательского бота
ADMIN_CHAT_ID = os.getenv("ADMIN_CHAT_ID")  # твой Telegram ID

# Дни для проверки
NOTIFY_DAYS = [3, 1, 0]  # за 3 дня, за 1 день, сегодня

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def send_telegram_message(message: str):
    """Отправка сообщения в Telegram админу"""
    if not BOT_TOKEN or not ADMIN_CHAT_ID:
        print("❌ Не настроены TELEGRAM_BOT_TOKEN или ADMIN_CHAT_ID")
        return False
    
    url = f"https://api.telegram.org/bot{BOT_TOKEN}/sendMessage"
    data = {
        "chat_id": ADMIN_CHAT_ID,
        "text": message,
        "parse_mode": "HTML"
    }
    
    try:
        response = requests.post(url, data=data, timeout=10)
        if response.status_code == 200:
            print("✅ Уведомление отправлено в Telegram")
            return True
        else:
            print(f"❌ Ошибка отправки: {response.status_code} - {response.text}")
            return False
    except Exception as e:
        print(f"❌ Исключение: {e}")
        return False

def get_users_expiring_soon(days_threshold: int):
    """Получает пользователей, у которых срок истекает через days_threshold дней"""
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

def get_expired_users():
    """Получает пользователей, у которых срок уже истёк"""
    conn = get_db()
    today = datetime.now().date()
    
    users = conn.execute("""
        SELECT id, name, email, expires_at
        FROM users
        WHERE email IS NOT NULL AND email != ''
          AND date(expires_at) < date(?)
          AND is_active = 1
    """, (today.isoformat(),)).fetchall()
    
    conn.close()
    return users

def main():
    """Основная функция"""
    print(f"🔄 Проверка подписок... {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    
    messages = []
    
    # 1. Проверяем истекающие
    for days in NOTIFY_DAYS:
        users = get_users_expiring_soon(days)
        if users:
            days_text = "сегодня" if days == 0 else f"через {days} дня"
            msg = f"⚠️ <b>{len(users)} пользователей</b> — подписка истекает {days_text}:\n"
            for u in users:
                msg += f"  • #{u['id']} {u['name']} ({u['email']}) — {u['expires_at'][:10]}\n"
            messages.append(msg)
    
    # 2. Проверяем истёкших
    expired = get_expired_users()
    if expired:
        msg = f"❌ <b>{len(expired)} пользователей</b> — подписка ИСТЕКЛА:\n"
        for u in expired:
            msg += f"  • #{u['id']} {u['name']} ({u['email']}) — истекло {u['expires_at'][:10]}\n"
        messages.append(msg)
    
    # 3. Отправляем одно сообщение со всеми данными
    if messages:
        full_message = "📊 <b>Ежедневный отчёт по подпискам VPN</b>\n\n" + "\n\n".join(messages)
        send_telegram_message(full_message)
    else:
        send_telegram_message("✅ Все подписки в порядке. Истекающих нет.")

if __name__ == "__main__":
    main()
