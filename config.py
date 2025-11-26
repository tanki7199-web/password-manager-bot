"""
Конфигурация бота
"""
import os
from dotenv import load_dotenv

load_dotenv()

# Токен бота из переменных окружения
BOT_TOKEN = os.getenv("BOT_TOKEN", "")

# Настройки безопасности
ARGON2_TIME_COST = 2
ARGON2_MEMORY_COST = 65536
ARGON2_PARALLELISM = 1
ARGON2_HASH_LENGTH = 32

# PBKDF2 настройки
PBKDF2_ITERATIONS = 100000
PBKDF2_KEY_LENGTH = 32

# Время жизни временных сообщений (секунды)
MESSAGE_DELETE_TIMEOUT = 60

# Проверка наличия токена
if not BOT_TOKEN:
    raise ValueError("BOT_TOKEN не установлен в переменных окружения!")

