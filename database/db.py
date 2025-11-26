"""
Модуль для работы с базой данных SQLite
"""
import sqlite3
import os
import logging
from typing import Optional, Tuple, List
from datetime import datetime

logger = logging.getLogger(__name__)

DB_PATH = "passwords.db"


class Database:
    """Класс для работы с базой данных"""
    
    def __init__(self, db_path: str = DB_PATH):
        self.db_path = db_path
        self._init_db()
    
    def _get_connection(self) -> sqlite3.Connection:
        """Получить соединение с БД"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn
    
    def _init_db(self):
        """Инициализация базы данных и создание таблиц"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            
            # Таблица пользователей
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id INTEGER PRIMARY KEY,
                    master_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)
            
            # Таблица паролей
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS passwords (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    name TEXT NOT NULL,
                    encrypted_password TEXT NOT NULL,
                    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(user_id),
                    UNIQUE(user_id, name)
                )
            """)
            
            conn.commit()
            conn.close()
            logger.info("База данных инициализирована успешно")
        except Exception as e:
            logger.error(f"Ошибка инициализации БД: {e}")
            raise
    
    def user_exists(self, user_id: int) -> bool:
        """Проверить существование пользователя"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM users WHERE user_id = ?", (user_id,))
            result = cursor.fetchone() is not None
            conn.close()
            return result
        except Exception as e:
            logger.error(f"Ошибка проверки пользователя: {e}")
            return False
    
    def create_user(self, user_id: int, master_hash: str, salt: str) -> bool:
        """Создать нового пользователя"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                "INSERT INTO users (user_id, master_hash, salt) VALUES (?, ?, ?)",
                (user_id, master_hash, salt)
            )
            conn.commit()
            conn.close()
            logger.info(f"Пользователь {user_id} создан")
            return True
        except sqlite3.IntegrityError:
            logger.warning(f"Пользователь {user_id} уже существует")
            return False
        except Exception as e:
            logger.error(f"Ошибка создания пользователя: {e}")
            return False
    
    def get_user(self, user_id: int) -> Optional[Tuple[str, str]]:
        """Получить хеш и соль пользователя"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT master_hash, salt FROM users WHERE user_id = ?",
                (user_id,)
            )
            result = cursor.fetchone()
            conn.close()
            if result:
                return (result[0], result[1])
            return None
        except Exception as e:
            logger.error(f"Ошибка получения пользователя: {e}")
            return None
    
    def save_password(self, user_id: int, name: str, encrypted_password: str) -> bool:
        """Сохранить зашифрованный пароль"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """INSERT INTO passwords (user_id, name, encrypted_password) 
                   VALUES (?, ?, ?)
                   ON CONFLICT(user_id, name) DO UPDATE SET 
                   encrypted_password = excluded.encrypted_password,
                   created_at = CURRENT_TIMESTAMP""",
                (user_id, name, encrypted_password)
            )
            conn.commit()
            conn.close()
            logger.info(f"Пароль '{name}' сохранен для пользователя {user_id}")
            return True
        except Exception as e:
            logger.error(f"Ошибка сохранения пароля: {e}")
            return False
    
    def get_password(self, user_id: int, name: str) -> Optional[str]:
        """Получить зашифрованный пароль по имени"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT encrypted_password FROM passwords WHERE user_id = ? AND name = ?",
                (user_id, name)
            )
            result = cursor.fetchone()
            conn.close()
            if result:
                return result[0]
            return None
        except Exception as e:
            logger.error(f"Ошибка получения пароля: {e}")
            return None
    
    def list_passwords(self, user_id: int) -> List[str]:
        """Получить список названий всех паролей пользователя"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                "SELECT name FROM passwords WHERE user_id = ? ORDER BY name",
                (user_id,)
            )
            results = cursor.fetchall()
            conn.close()
            return [row[0] for row in results]
        except Exception as e:
            logger.error(f"Ошибка получения списка паролей: {e}")
            return []
    
    def delete_password(self, user_id: int, name: str) -> bool:
        """Удалить пароль"""
        try:
            conn = self._get_connection()
            cursor = conn.cursor()
            cursor.execute(
                "DELETE FROM passwords WHERE user_id = ? AND name = ?",
                (user_id, name)
            )
            conn.commit()
            deleted = cursor.rowcount > 0
            conn.close()
            if deleted:
                logger.info(f"Пароль '{name}' удален для пользователя {user_id}")
            return deleted
        except Exception as e:
            logger.error(f"Ошибка удаления пароля: {e}")
            return False


