from fastapi import HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
import logging

logger = logging.getLogger(__name__)

class ErrorResponse:
    """Единый формат ошибок для API"""
    
    @staticmethod
    def format(status_code: int, message: str, details: dict = None) -> dict:
        return {
            "status": "error",
            "status_code": status_code,
            "message": message,
            "details": details or {}
        }

def setup_exception_handlers(app):
    """Настраивает глобальные обработчики ошибок"""
    
    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        logger.warning(f"HTTPException: {exc.detail} | Path: {request.url.path}")
        return JSONResponse(
            status_code=exc.status_code,
            content=ErrorResponse.format(
                status_code=exc.status_code,
                message=exc.detail,
                details={"path": request.url.path}
            )
        )
    
    @app.exception_handler(ValidationError)
    async def validation_exception_handler(request: Request, exc: ValidationError):
        logger.warning(f"ValidationError: {exc.errors()} | Path: {request.url.path}")
        return JSONResponse(
            status_code=422,
            content=ErrorResponse.format(
                status_code=422,
                message="Ошибка валидации данных",
                details=exc.errors()
            )
        )
    
    @app.exception_handler(Exception)
    async def general_exception_handler(request: Request, exc: Exception):
        logger.error(f"Unhandled exception: {exc} | Path: {request.url.path}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content=ErrorResponse.format(
                status_code=500,
                message="Внутренняя ошибка сервера",
                details={"path": request.url.path}
            )
        )
