import pytest
from fastapi.testclient import TestClient
from main import app

@pytest.fixture
def client():
    """Тестовый клиент для всех интеграционных тестов"""
    return TestClient(app)

@pytest.fixture
def test_user():
    """Создаёт тестового пользователя и возвращает его данные"""
    return {
        "email": "integration@example.com",
        "password": "Test1234",
        "full_name": "Integration Test"
    }
