import pytest
import sqlite3
from fastapi.testclient import TestClient
from main import app

# Отключаем Rate Limiting для тестов
from rate_limiter import limiter
limiter.enabled = False

client = TestClient(app)

@pytest.fixture(autouse=True)
def clean_db():
    """Очищает тестовых пользователей перед каждым тестом"""
    conn = sqlite3.connect("/root/vpn_api/vpn.db")
    conn.execute("DELETE FROM users WHERE email LIKE '%integration%'")
    conn.commit()
    conn.close()
    yield

def test_integration_register_and_login():
    """Интеграционный тест: регистрация → логин → получение статуса"""
    
    # 1. Регистрация
    register_response = client.post("/auth/register", json={
        "email": "integration@example.com",
        "password": "Test1234",
        "full_name": "Integration Test"
    })
    assert register_response.status_code == 200
    user_data = register_response.json()
    assert "id" in user_data
    user_id = user_data["id"]
    
    # 2. Логин
    login_response = client.post("/auth/login",
        data={"username": "integration@example.com", "password": "Test1234"},
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert login_response.status_code == 200
    token_data = login_response.json()
    assert "access_token" in token_data
    access_token = token_data["access_token"]
    
    # 3. Запрос статуса с токеном
    status_response = client.get(
        f"/app/status/{user_id}",
        headers={"Authorization": f"Bearer {access_token}"}
    )
    assert status_response.status_code == 200
    status_data = status_response.json()
    assert status_data["user_id"] == user_id
    assert status_data["status"] in ["active", "permanent", "expired"]
    
    print(f"✅ Интеграционный тест пройден! Пользователь {user_id} успешно создан, вошёл и получил статус.")

def test_integration_rate_limiting():
    """Интеграционный тест: проверка Rate Limiting (включен)"""
    
    # Временно включаем Rate Limiting для этого теста
    limiter.enabled = True
    
    # Отправляем 4 запроса подряд (лимит 3/мин)
    for i in range(4):
        response = client.post("/auth/login",
            data={"username": "nonexistent@example.com", "password": "wrong"},
            headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        if i < 3:
            assert response.status_code == 401  # Неверные данные → 401
        else:
            assert response.status_code == 429  # Превышен лимит → 429
            print("✅ Rate Limiting сработал на 4-м запросе!")
    
    # Отключаем Rate Limiting обратно
    limiter.enabled = False
