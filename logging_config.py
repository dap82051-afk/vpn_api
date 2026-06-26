import logging
import os
import json
from logging.handlers import RotatingFileHandler
from utils.mask import mask_password

def setup_logging():
    """Настройка логирования для всего приложения с маскировкой паролей"""

    # Создаём папку для логов если её нет
    log_dir = "/root/vpn_api/logs"
    os.makedirs(log_dir, exist_ok=True)

    # Формат логов
    log_format = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"

    # Корневой логгер
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)

    # === КАСТОМНЫЙ ФОРМАТТЕР С МАСКИРОВКОЙ ===
    class MaskingFormatter(logging.Formatter):
        def format(self, record):
            # Если сообщение содержит данные с паролями — маскируем
            if hasattr(record, 'mask_data') and record.mask_data:
                try:
                    data = json.loads(record.getMessage())
                    masked = mask_password(data)
                    record.msg = json.dumps(masked, ensure_ascii=False)
                except:
                    pass
            return super().format(record)

    # Хендлер для консоли (с маскировкой)
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(MaskingFormatter(log_format, date_format))

    # Хендлер для файла (с маскировкой и ротацией)
    file_handler = RotatingFileHandler(
        f"{log_dir}/app.log",
        maxBytes=10_000_000,  # 10 МБ
        backupCount=3
    )
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(MaskingFormatter(log_format, date_format))

    # Очищаем старые хендлеры и добавляем новые
    logger.handlers.clear()
    logger.addHandler(console_handler)
    logger.addHandler(file_handler)

    return logger

# Создаём логгер для использования в других модулях
logger = setup_logging()
