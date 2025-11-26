"""
Утилиты для генерации паролей, шифрования и проверки сложности
"""
import secrets
import string
import re
from typing import Tuple
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64
import logging
import config

logger = logging.getLogger(__name__)

# Неоднозначные символы (легко перепутать)
AMBIGUOUS_CHARS = "lI1O0"


def generate_password(length: int, level: str) -> str:
    """
    Генерирует пароль заданной длины и уровня сложности
    
    Args:
        length: Длина пароля
        level: Уровень сложности (простой, средний, сложный)
    
    Returns:
        Сгенерированный пароль
    """
    if length < 4:
        length = 4
    if length > 128:
        length = 128
    
    level = level.lower()
    
    if level == "простой":
        # Только буквы и цифры
        chars = string.ascii_letters + string.digits
    elif level == "средний":
        # Буквы, цифры и базовые спецсимволы
        chars = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
    elif level == "сложный":
        # Все символы, но без неоднозначных
        chars = string.ascii_letters + string.digits + string.punctuation
        # Убираем неоднозначные символы
        chars = ''.join(c for c in chars if c not in AMBIGUOUS_CHARS)
    else:
        # По умолчанию средний
        chars = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    password = ''.join(secrets.choice(chars) for _ in range(length))
    return password


def check_password_strength(password: str) -> Tuple[str, str]:
    """
    Проверяет сложность пароля
    
    Args:
        password: Пароль для проверки
    
    Returns:
        Кортеж (уровень, описание)
    """
    if not password:
        return "пустой", "Пароль отсутствует"
    
    length = len(password)
    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*()_+\-=\[\]{}|;:,.<>?]', password))
    has_ambiguous = any(c in AMBIGUOUS_CHARS for c in password)
    
    # Подсчет категорий
    categories = sum([has_lower, has_upper, has_digit, has_special])
    
    # Определение уровня
    if length < 8:
        level = "простой"
        description = "Слишком короткий пароль (менее 8 символов)"
    elif not (has_lower or has_upper) and not has_digit:
        level = "простой"
        description = "Только буквы или только цифры"
    elif categories == 1 or (categories == 2 and length < 12):
        level = "простой"
        description = "Используется только одна категория символов"
    elif categories == 2 and length >= 12:
        level = "средний"
        description = "Две категории символов, длина ≥12"
    elif categories == 3:
        level = "средний"
        description = "Три категории символов"
    elif categories == 4 and length >= 12 and not has_ambiguous:
        level = "сложный"
        description = "Все категории символов, длина ≥12, нет неоднозначных символов"
    elif categories == 4:
        level = "средний"
        description = "Все категории, но есть неоднозначные символы или длина <12"
    else:
        level = "средний"
        description = "Средняя сложность"
    
    # Дополнительные замечания
    notes = []
    if has_ambiguous:
        notes.append("содержит неоднозначные символы (l, I, 1, O, 0)")
    if length < 12:
        notes.append(f"длина {length} символов (рекомендуется ≥12)")
    if notes:
        description += f" ({', '.join(notes)})"
    
    return level, description


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """
    Генерирует ключ шифрования из пароля и соли через PBKDF2
    
    Args:
        password: Мастер-пароль
        salt: Соль для PBKDF2
    
    Returns:
        Ключ для Fernet
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=config.PBKDF2_KEY_LENGTH,
        salt=salt,
        iterations=config.PBKDF2_ITERATIONS,
        backend=default_backend()
    )
    key = base64.urlsafe_b64encode(kdf.derive(password.encode()))
    return key


def encrypt_password(password: str, master_password: str, salt: bytes) -> str:
    """
    Шифрует пароль с использованием Fernet
    
    Args:
        password: Пароль для шифрования
        master_password: Мастер-пароль
        salt: Соль для генерации ключа
    
    Returns:
        Зашифрованный пароль (base64)
    """
    try:
        key = derive_key_from_password(master_password, salt)
        fernet = Fernet(key)
        encrypted = fernet.encrypt(password.encode())
        return base64.urlsafe_b64encode(encrypted).decode()
    except Exception as e:
        logger.error(f"Ошибка шифрования: {e}")
        raise


def decrypt_password(encrypted_password: str, master_password: str, salt: bytes) -> str:
    """
    Дешифрует пароль
    
    Args:
        encrypted_password: Зашифрованный пароль (base64)
        master_password: Мастер-пароль
        salt: Соль для генерации ключа
    
    Returns:
        Расшифрованный пароль
    """
    try:
        key = derive_key_from_password(master_password, salt)
        fernet = Fernet(key)
        encrypted_bytes = base64.urlsafe_b64decode(encrypted_password.encode())
        decrypted = fernet.decrypt(encrypted_bytes)
        return decrypted.decode()
    except Exception as e:
        logger.error(f"Ошибка дешифрования: {e}")
        raise ValueError("Неверный мастер-пароль или поврежденные данные")

