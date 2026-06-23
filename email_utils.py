import os
import requests
from dotenv import load_dotenv

load_dotenv()

UNISENDER_API_KEY = os.getenv("UNISENDER_API_KEY")
FROM_EMAIL = os.getenv("UNISENDER_FROM_EMAIL", "dap82051@gmail.com")
FROM_NAME = "VPN 4 Friends"

def send_email(to_email: str, subject: str, body: str):
    """
    Отправка email через Unisender API
    """
    if not UNISENDER_API_KEY:
        print("❌ UNISENDER_API_KEY не настроен")
        return False
    
    if not to_email or to_email.strip() == "":
        print("❌ Email получателя пустой")
        return False
    
    url = "https://api.unisender.com/ru/api/sendEmail"
    
    data = {
        "api_key": UNISENDER_API_KEY,
        "format": "json",
        "email": to_email,
        "sender_name": FROM_NAME,
        "sender_email": FROM_EMAIL,
        "subject": subject,
        "body": body
    }
    
    try:
        response = requests.post(url, data=data)
        result = response.json()
        
        if result.get("status") == "success":
            print(f"✅ Письмо отправлено на {to_email}")
            return True
        else:
            error = result.get("error", "Неизвестная ошибка")
            print(f"❌ Ошибка Unisender: {error}")
            return False
    except Exception as e:
        print(f"❌ Исключение: {e}")
        return False

def send_subscription_warning(email: str, name: str, days_left: int, expires_at: str):
    """
    Отправка предупреждения об истечении подписки
    """
    if not email:
        print(f"❌ Нет email для пользователя {name}")
        return False
    
    if days_left == 0:
        subject = "⚠️ Ваша VPN-подписка истекла!"
        body = f"""Здравствуйте, {name or 'Пользователь'}!

Ваша VPN-подписка истекла ({expires_at}).

Чтобы продолжить пользоваться VPN, продлите подписку в приложении.

С уважением,
VPN Service
"""
    else:
        days_text = "сегодня" if days_left == 0 else f"через {days_left} дня"
        subject = f"⚠️ Ваша VPN-подписка истекает {days_text}!"
        body = f"""Здравствуйте, {name or 'Пользователь'}!

Ваша VPN-подписка истекает {days_text} ({expires_at}).

Чтобы продолжить пользоваться VPN, продлите подписку в приложении.

С уважением,
VPN Service
"""
    
    return send_email(email, subject, body)
