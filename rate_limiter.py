from slowapi import Limiter
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from fastapi import Request, HTTPException
import logging

logger = logging.getLogger(__name__)

# Создаём лимитер с базовым ключом по IP
limiter = Limiter(key_func=get_remote_address)

# Обработчик ошибки превышения лимита
async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded):
    logger.warning(f"Rate limit exceeded: {request.client.host} на {request.url.path}")
    raise HTTPException(status_code=429, detail="Too Many Requests")
