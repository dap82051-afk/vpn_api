from pydantic import BaseModel, EmailStr

class UserCreate(BaseModel):
    """Схема для регистрации"""
    email: EmailStr
    password: str
    full_name: str

class UserResponse(BaseModel):
    """Схема для ответа (без пароля)"""
    id: int
    email: EmailStr
    full_name: str

    class Config:
        from_attributes = True
