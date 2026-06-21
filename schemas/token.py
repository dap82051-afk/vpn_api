from pydantic import BaseModel

class Token(BaseModel):
    """Ответ при логине"""
    access_token: str
    refresh_token: str
    token_type: str = "bearer"

class TokenData(BaseModel):
    """Данные внутри токена"""
    user_id: int

class RefreshRequest(BaseModel):
    """Запрос на обновление токена"""
    refresh_token: str
