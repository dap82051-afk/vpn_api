import pytest
import sqlite3
import time
from fastapi.testclient import TestClient
from main import app

# Отключаем Rate Limiting для тестов (чтобы не падал на 429)
from rate_limiter import limiter
limiter.enabled = False

client = TestClient(app)

@pytest.fixture(autouse=True)
def clean_db():
    """Очищает тестового пользователя перед каждым тестом"""
    conn = sqlite3.connect("/root/vpn_api/vpn.db")
    conn.execute("DELETE FROM users WHERE email = 'test@example.com'")
    conn.commit()
    conn.close()
    yield

def test_register_success():
    """Успешная регистрация"""
    response = client.post("/auth/register", json={
        "email": "test@example.com",
        "password": "Test1234",
        "full_name": "Test User"
    })
    assert response.status_code == 200
    data = response.json()
    assert data["email"] == "test@example.com"
    assert "id" in data

def test_register_duplicate_email():
    """Регистрация с уже существующим email"""
    # Сначала создаём пользователя
    client.post("/auth/register", json={
        "email": "test@example.com",
        "password": "Test1234",
        "full_name": "Test User"
    })
    
    # Пытаемся создать второго с таким же email
    response = client.post("/auth/register", json={
        "email": "test@example.com",
        "password": "Test1234",
        "full_name": "Test User"
    })
    assert response.status_code == 400
    assert response.json()["detail"] == "Email already registered"

def test_login_success():
    """Успешный логин"""
    # Сначала создаём пользователя
    client.post("/auth/register", json={
        "email": "test@example.com",
        "password": "Test1234",
        "full_name": "Test User"
    })
    
    # Логинимся
    response = client.post("/auth/login",
        data={"username": "test@example.com", "password": "Test1234"},
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert response.status_code == 200
    data = response.json()
    assert "access_token" in data
    assert "refresh_token" in data
    assert data["token_type"] == "bearer"

def test_login_wrong_password():
    """Логин с неверным паролем"""
    # Сначала создаём пользователя
    client.post("/auth/register", json={
        "email": "test@example.com",
        "password": "Test1234",
        "full_name": "Test User"
    })
    
    # Логинимся с неверным паролем
    response = client.post("/auth/login",
        data={"username": "test@example.com", "password": "wrongpassword"},
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect email or password"

def test_login_nonexistent_user():
    """Логин с несуществующим пользователем"""
    response = client.post("/auth/login",
        data={"username": "nonexistent@example.com", "password": "Test1234"},
        headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    assert response.status_code == 401
    assert response.json()["detail"] == "Incorrect email or password"

def test_register_short_password():
    """Регистрация с коротким паролем (должна вернуть ошибку валидации)"""
    response = client.post("/auth/register", json={
        "email": "test@example.com",
        "password": "123",
        "full_name": "Test User"
    })
    assert response.status_code == 422  # FastAPI возвращает 422 при ошибке валидации
    data = response.json()
    assert "detail" in data
    # Проверяем, что ошибка связана с длиной пароля
    error_message = str(data)
    assert "String should have at least 8 characters" in error_message
