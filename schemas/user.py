from pydantic import BaseModel
from typing import Optional

class UserCreate(BaseModel):
    name: str
    expires_in: Optional[int] = None

class UserResponse(BaseModel):
    id: int
    name: str
    uuid: str
    config: str
    created_at: str
    expires_at: Optional[str] = None
