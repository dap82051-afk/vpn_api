import os
import uuid
import requests
import json
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException, Request, Header
from pydantic import BaseModel

# === НАСТРОЙКИ ===
SHOP_ID = "1390170"
SECRET_KEY = "test_drQaaHmruhlqncTGX3v93XPP8vWY9pcMejEPaqTra7I"
YOOKASSA_API_URL = "https://api.yookassa.ru/v3/payments"

# === МОДЕЛИ ===
class PaymentCreate(BaseModel):
    user_id: int
    amount: float = 100.00
    description: str = "VPN подписка"

class PaymentResponse(BaseModel):
    payment_id: str
    confirmation_url: str
    status: str

# === ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ===
def get_auth_header():
    """Возвращает заголовок для аутентификации в ЮKassa"""
    import base64
    auth_str = f"{SHOP_ID}:{SECRET_KEY}"
    auth_bytes = auth_str.encode('ascii')
    base64_bytes = base64.b64encode(auth_bytes)
    base64_auth = base64_bytes.decode('ascii')
    return f"Basic {base64_auth}"

def create_yookassa_payment(amount: float, description: str, user_id: int):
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
            "return_url": f"https://vpn4friends.duckdns.org/payment/success?user_id={user_id}"
        },
        "description": description,
        "metadata": {
            "user_id": str(user_id)
        }
    }
    
    headers = {
        "Authorization": get_auth_header(),
        "Idempotence-Key": idempotence_key,
        "Content-Type": "application/json"
    }
    
    response = requests.post(YOOKASSA_API_URL, headers=headers, json=payload)
    
    if response.status_code != 200:
        raise Exception(f"Ошибка создания платежа: {response.text}")
    
    return response.json()

# === ЭНДПОИНТЫ ===
def setup_payment_routes(app: FastAPI):
    
    @app.post("/api/payment/create", response_model=PaymentResponse)
    async def create_payment(payment: PaymentCreate):
        """Создание платежа для пользователя"""
        try:
            result = create_yookassa_payment(
                amount=payment.amount,
                description=payment.description,
                user_id=payment.user_id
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
                user_id = payment_data.get("metadata", {}).get("user_id")
                
                if user_id:
                    # Здесь вызываем функцию продления подписки
                    from main import app_extend
                    # await app_extend(int(user_id), days=30)
                    print(f"✅ Платёж {payment_id} успешен! Продлеваем подписку для user {user_id}")
                else:
                    print(f"⚠️ Не найден user_id в метаданных")
            
            return {"status": "ok"}
        except Exception as e:
            print(f"❌ Ошибка обработки webhook: {e}")
            raise HTTPException(status_code=500, detail=str(e))
