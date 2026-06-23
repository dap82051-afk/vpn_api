import logging
import os
from logging.handlers import RotatingFileHandler

def setup_logging():
    """Настройка логирования для всего приложения"""
    
    # Создаём папку для логов если её нет
    log_dir = "/root/vpn_api/logs"
    os.makedirs(log_dir, exist_ok=True)
    
    # Формат логов
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"
    
    # Корневой логгер
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    
    # Хендлер для консоли
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(logging.Formatter(log_format, date_format))
    
    # Хендлер для файла (с ротацией 10 МБ, храним 3 файла)
    file_handler = RotatingFileHandler(
        f"{log_dir}/app.log",
        maxBytes=10_000_000,  # 10 МБ
        backupCount=3
    )
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(logging.Formatter(log_format, date_format))
    
    # Очищаем старые хендлеры и добавляем новые
    logger.handlers.clear()
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    
    return logger

# Создаём логгер для использования в других модулях
logger = setup_logging()
