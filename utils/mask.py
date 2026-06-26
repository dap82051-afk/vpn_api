import re

def mask_password(data: dict) -> dict:
    """Маскирует поля с паролями в словаре"""
    if not data:
        return data
    
    masked = data.copy()
    password_fields = ["password", "new_password", "hashed_password"]
    
    for field in password_fields:
        if field in masked and masked[field]:
            masked[field] = "***"
    
    return masked

