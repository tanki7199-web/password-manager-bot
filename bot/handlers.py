"""
Обработчики команд и сообщений бота
"""
import base64
import logging
import secrets
from typing import Dict, Optional
from aiogram import Router, F
from aiogram.filters import Command, StateFilter
from aiogram.fsm.context import FSMContext
from aiogram.types import Message
from aiogram.utils.markdown import code, bold
import argon2
from asyncio import sleep

from database.db import Database
from bot.utils import (
    generate_password,
    check_password_strength,
    encrypt_password,
    decrypt_password
)
from bot.states import MasterPasswordStates, GenerateStates, SaveStates
from bot.keyboards import (
    get_level_keyboard,
    get_cancel_keyboard,
    get_main_keyboard
)
import config

logger = logging.getLogger(__name__)

router = Router()
db = Database()

# Хранилище сессий: user_id -> (master_password, salt_bytes)
active_sessions: Dict[int, tuple] = {}

# Хранилище последних сгенерированных паролей: user_id -> password
last_generated_passwords: Dict[int, str] = {}


def get_user_session(user_id: int) -> Optional[tuple]:
    """Получить активную сессию пользователя"""
    return active_sessions.get(user_id)


def set_user_session(user_id: int, master_password: str, salt: bytes):
    """Установить активную сессию пользователя"""
    active_sessions[user_id] = (master_password, salt)


def clear_user_session(user_id: int):
    """Очистить сессию пользователя"""
    active_sessions.pop(user_id, None)
    last_generated_passwords.pop(user_id, None)


@router.message(Command("start"))
async def cmd_start(message: Message, state: FSMContext):
    """Обработчик команды /start"""
    user_id = message.from_user.id
    
    # Проверяем, есть ли пользователь в БД
    if not db.user_exists(user_id):
        # Новый пользователь - запрашиваем мастер-пароль
        await message.answer(
            "🔐 Добро пожаловать!\n\n"
            "Это ваш первый запуск. Пожалуйста, установите мастер-пароль.\n"
            "Мастер-пароль будет использоваться для шифрования ваших паролей.\n\n"
            "⚠️ ВАЖНО: Запомните мастер-пароль! Без него вы не сможете восстановить свои пароли.\n\n"
            "Введите мастер-пароль:",
            reply_markup=get_cancel_keyboard()
        )
        await state.set_state(MasterPasswordStates.waiting_for_new_password)
    else:
        # Существующий пользователь - запрашиваем пароль для входа
        await message.answer(
            "🔐 Введите мастер-пароль для входа:",
            reply_markup=get_cancel_keyboard()
        )
        await state.set_state(MasterPasswordStates.waiting_for_password)


@router.message(StateFilter(MasterPasswordStates.waiting_for_new_password))
async def process_new_master_password(message: Message, state: FSMContext):
    """Обработка нового мастер-пароля"""
    if message.text == "❌ Отмена":
        await state.clear()
        await message.answer("❌ Операция отменена", reply_markup=get_main_keyboard())
        return
    
    master_password = message.text.strip()
    
    if len(master_password) < 8:
        await message.answer(
            "❌ Мастер-пароль должен содержать минимум 8 символов.\n"
            "Пожалуйста, введите более надежный пароль:"
        )
        return
    
    try:
        user_id = message.from_user.id
        
        # Генерируем соль
        salt = secrets.token_bytes(16)
        salt_b64 = base64.b64encode(salt).decode()
        
        # Хешируем пароль через Argon2
        hasher = argon2.PasswordHasher(
            time_cost=config.ARGON2_TIME_COST,
            memory_cost=config.ARGON2_MEMORY_COST,
            parallelism=config.ARGON2_PARALLELISM,
            hash_len=config.ARGON2_HASH_LENGTH
        )
        master_hash = hasher.hash(master_password)
        
        # Сохраняем в БД
        if db.create_user(user_id, master_hash, salt_b64):
            # Устанавливаем сессию
            set_user_session(user_id, master_password, salt)
            
            await state.clear()
            await message.answer(
                "✅ Мастер-пароль успешно установлен!\n\n"
                "Теперь вы можете использовать бота.\n"
                "Введите /help для списка команд.",
                reply_markup=get_main_keyboard()
            )
            logger.info(f"Пользователь {user_id} установил мастер-пароль")
        else:
            await message.answer(
                "❌ Ошибка при создании пользователя. Попробуйте еще раз."
            )
    except Exception as e:
        logger.error(f"Ошибка установки мастер-пароля: {e}")
        await message.answer("❌ Произошла ошибка. Попробуйте еще раз.")


@router.message(StateFilter(MasterPasswordStates.waiting_for_password))
async def process_master_password_login(message: Message, state: FSMContext):
    """Обработка мастер-пароля для входа"""
    if message.text == "❌ Отмена":
        await state.clear()
        await message.answer("❌ Операция отменена", reply_markup=get_main_keyboard())
        return
    
    master_password = message.text.strip()
    user_id = message.from_user.id
    
    try:
        # Получаем данные пользователя
        user_data = db.get_user(user_id)
        if not user_data:
            await message.answer("❌ Пользователь не найден. Используйте /start")
            await state.clear()
            return
        
        master_hash, salt_b64 = user_data
        salt = base64.b64decode(salt_b64.encode())
        
        # Проверяем пароль
        hasher = argon2.PasswordHasher()
        try:
            hasher.verify(master_hash, master_password)
            # Пароль верный - устанавливаем сессию
            set_user_session(user_id, master_password, salt)
            await state.clear()
            await message.answer(
                "✅ Вход выполнен успешно!\n\n"
                "Введите /help для списка команд.",
                reply_markup=get_main_keyboard()
            )
            logger.info(f"Пользователь {user_id} вошел в систему")
        except argon2.exceptions.VerifyMismatchError:
            await message.answer(
                "❌ Неверный мастер-пароль.\n"
                "Попробуйте еще раз или введите /start для повторной попытки:"
            )
    except Exception as e:
        logger.error(f"Ошибка входа: {e}")
        await message.answer("❌ Произошла ошибка. Попробуйте еще раз.")


def require_session(func):
    """Декоратор для проверки активной сессии"""
    async def wrapper(message: Message, state: FSMContext, *args, **kwargs):
        user_id = message.from_user.id
        if not get_user_session(user_id):
            await message.answer(
                "🔐 Для использования этой команды необходимо войти в систему.\n"
                "Введите /start для входа."
            )
            return
        return await func(message, state, *args, **kwargs)
    return wrapper


@router.message(Command("generate"))
async def cmd_generate(message: Message, state: FSMContext):
    """Обработчик команды /generate"""
    user_id = message.from_user.id
    
    if not get_user_session(user_id):
        await message.answer(
            "🔐 Для использования этой команды необходимо войти в систему.\n"
            "Введите /start для входа."
        )
        return
    
    # Парсим аргументы
    args = message.text.split()[1:] if len(message.text.split()) > 1 else []
    
    if len(args) == 0:
        # Нет аргументов - запрашиваем длину
        await message.answer(
            "📏 Введите длину пароля (от 4 до 128 символов):",
            reply_markup=get_cancel_keyboard()
        )
        await state.set_state(GenerateStates.waiting_for_length)
    elif len(args) == 1:
        # Только длина - запрашиваем уровень
        try:
            length = int(args[0])
            if length < 4 or length > 128:
                await message.answer("❌ Длина должна быть от 4 до 128 символов")
                return
            await state.update_data(length=length)
            await message.answer(
                "🎯 Выберите уровень сложности:",
                reply_markup=get_level_keyboard()
            )
            await state.set_state(GenerateStates.waiting_for_level)
        except ValueError:
            await message.answer("❌ Длина должна быть числом")
    elif len(args) >= 2:
        # Есть длина и уровень
        try:
            length = int(args[0])
            if length < 4 or length > 128:
                await message.answer("❌ Длина должна быть от 4 до 128 символов")
                return
            level = args[1].lower()
            if level not in ["простой", "средний", "сложный"]:
                await message.answer("❌ Уровень должен быть: простой, средний или сложный")
                return
            
            # Генерируем пароль
            password = generate_password(length, level)
            last_generated_passwords[user_id] = password
            
            # Проверяем сложность
            strength, description = check_password_strength(password)
            
            await message.answer(
                f"✅ Пароль сгенерирован!\n\n"
                f"{code(password)}\n\n"
                f"📊 Оценка сложности: {bold(strength.upper())}\n"
                f"📝 {description}\n\n"
                f"💾 Используйте /save <название> для сохранения пароля.",
                reply_markup=get_main_keyboard()
            )
        except ValueError:
            await message.answer("❌ Длина должна быть числом")
        except Exception as e:
            logger.error(f"Ошибка генерации пароля: {e}")
            await message.answer("❌ Ошибка при генерации пароля")


@router.message(StateFilter(GenerateStates.waiting_for_length))
async def process_length(message: Message, state: FSMContext):
    """Обработка длины пароля"""
    if message.text == "❌ Отмена":
        await state.clear()
        await message.answer("❌ Операция отменена", reply_markup=get_main_keyboard())
        return
    
    try:
        length = int(message.text.strip())
        if length < 4 or length > 128:
            await message.answer("❌ Длина должна быть от 4 до 128 символов. Попробуйте еще раз:")
            return
        
        await state.update_data(length=length)
        await message.answer(
            "🎯 Выберите уровень сложности:",
            reply_markup=get_level_keyboard()
        )
        await state.set_state(GenerateStates.waiting_for_level)
    except ValueError:
        await message.answer("❌ Длина должна быть числом. Попробуйте еще раз:")


@router.message(StateFilter(GenerateStates.waiting_for_level))
async def process_level(message: Message, state: FSMContext):
    """Обработка уровня сложности"""
    if message.text == "❌ Отмена":
        await state.clear()
        await message.answer("❌ Операция отменена", reply_markup=get_main_keyboard())
        return
    
    level = message.text.strip().lower()
    if level not in ["простой", "средний", "сложный"]:
        await message.answer("❌ Выберите уровень из предложенных вариантов:", reply_markup=get_level_keyboard())
        return
    
    user_id = message.from_user.id
    data = await state.get_data()
    length = data.get("length", 16)
    
    try:
        # Генерируем пароль
        password = generate_password(length, level)
        last_generated_passwords[user_id] = password
        
        # Проверяем сложность
        strength, description = check_password_strength(password)
        
        await state.clear()
        await message.answer(
            f"✅ Пароль сгенерирован!\n\n"
            f"{code(password)}\n\n"
            f"📊 Оценка сложности: {bold(strength.upper())}\n"
            f"📝 {description}\n\n"
            f"💾 Используйте /save <название> для сохранения пароля.",
            reply_markup=get_main_keyboard()
        )
    except Exception as e:
        logger.error(f"Ошибка генерации пароля: {e}")
        await message.answer("❌ Ошибка при генерации пароля")
        await state.clear()


@router.message(Command("save"))
async def cmd_save(message: Message, state: FSMContext):
    """Обработчик команды /save"""
    user_id = message.from_user.id
    
    if not get_user_session(user_id):
        await message.answer(
            "🔐 Для использования этой команды необходимо войти в систему.\n"
            "Введите /start для входа."
        )
        return
    
    # Проверяем, есть ли сгенерированный пароль
    if user_id not in last_generated_passwords:
        await message.answer(
            "❌ Нет сгенерированного пароля для сохранения.\n"
            "Сначала используйте /generate для создания пароля."
        )
        return
    
    # Парсим аргументы
    args = message.text.split()[1:] if len(message.text.split()) > 1 else []
    
    if len(args) == 0:
        await message.answer(
            "📝 Введите название для сохранения пароля:",
            reply_markup=get_cancel_keyboard()
        )
        await state.set_state(SaveStates.waiting_for_name)
    else:
        name = " ".join(args).strip()
        if not name:
            await message.answer("❌ Название не может быть пустым")
            return
        
        # Сохраняем пароль
        await save_password_handler(message, user_id, name, state)


@router.message(StateFilter(SaveStates.waiting_for_name))
async def process_save_name(message: Message, state: FSMContext):
    """Обработка названия для сохранения"""
    if message.text == "❌ Отмена":
        await state.clear()
        await message.answer("❌ Операция отменена", reply_markup=get_main_keyboard())
        return
    
    name = message.text.strip()
    if not name:
        await message.answer("❌ Название не может быть пустым. Попробуйте еще раз:")
        return
    
    user_id = message.from_user.id
    await save_password_handler(message, user_id, name, state)


async def save_password_handler(message: Message, user_id: int, name: str, state: FSMContext):
    """Обработчик сохранения пароля"""
    try:
        password = last_generated_passwords[user_id]
        master_password, salt = get_user_session(user_id)
        
        # Шифруем пароль
        encrypted = encrypt_password(password, master_password, salt)
        
        # Сохраняем в БД
        if db.save_password(user_id, name, encrypted):
            await state.clear()
            await message.answer(
                f"✅ Пароль сохранен под названием: {bold(name)}\n\n"
                f"Используйте /get {name} для получения пароля.",
                reply_markup=get_main_keyboard()
            )
        else:
            await message.answer("❌ Ошибка при сохранении пароля")
    except Exception as e:
        logger.error(f"Ошибка сохранения пароля: {e}")
        await message.answer("❌ Ошибка при сохранении пароля")
        await state.clear()


@router.message(Command("get"))
async def cmd_get(message: Message):
    """Обработчик команды /get"""
    user_id = message.from_user.id
    
    if not get_user_session(user_id):
        await message.answer(
            "🔐 Для использования этой команды необходимо войти в систему.\n"
            "Введите /start для входа."
        )
        return
    
    # Парсим аргументы
    args = message.text.split()[1:] if len(message.text.split()) > 1 else []
    
    if len(args) == 0:
        await message.answer(
            "❌ Укажите название пароля.\n"
            "Пример: /get gmail"
        )
        return
    
    name = " ".join(args).strip()
    
    try:
        master_password, salt = get_user_session(user_id)
        
        # Получаем зашифрованный пароль
        encrypted = db.get_password(user_id, name)
        if not encrypted:
            await message.answer(f"❌ Пароль с названием '{name}' не найден.")
            return
        
        # Дешифруем
        password = decrypt_password(encrypted, master_password, salt)
        
        # Отправляем пароль
        sent_message = await message.answer(
            f"🔑 Пароль для {bold(name)}:\n\n{code(password)}\n\n"
            f"⚠️ Это сообщение будет удалено через {config.MESSAGE_DELETE_TIMEOUT} секунд."
        )
        
        # Удаляем через указанное время
        await sleep(config.MESSAGE_DELETE_TIMEOUT)
        try:
            await sent_message.delete()
        except:
            pass  # Сообщение уже удалено или недоступно
        
    except ValueError as e:
        await message.answer(f"❌ {str(e)}")
    except Exception as e:
        logger.error(f"Ошибка получения пароля: {e}")
        await message.answer("❌ Ошибка при получении пароля")


@router.message(Command("list"))
async def cmd_list(message: Message):
    """Обработчик команды /list"""
    user_id = message.from_user.id
    
    if not get_user_session(user_id):
        await message.answer(
            "🔐 Для использования этой команды необходимо войти в систему.\n"
            "Введите /start для входа."
        )
        return
    
    try:
        passwords = db.list_passwords(user_id)
        
        if not passwords:
            await message.answer("📋 У вас пока нет сохраненных паролей.")
            return
        
        # Формируем список
        list_text = "📋 Ваши сохраненные пароли:\n\n"
        for i, name in enumerate(passwords, 1):
            list_text += f"{i}. {code(name)}\n"
        
        list_text += f"\nИспользуйте /get <название> для получения пароля."
        
        await message.answer(list_text, reply_markup=get_main_keyboard())
    except Exception as e:
        logger.error(f"Ошибка получения списка: {e}")
        await message.answer("❌ Ошибка при получении списка паролей")


@router.message(Command("check"))
async def cmd_check(message: Message):
    """Обработчик команды /check"""
    # Парсим аргументы
    args = message.text.split()[1:] if len(message.text.split()) > 1 else []
    
    if len(args) == 0:
        await message.answer(
            "❌ Укажите пароль для проверки.\n"
            "Пример: /check MyPassword123!"
        )
        return
    
    password = " ".join(args).strip()
    
    try:
        strength, description = check_password_strength(password)
        
        await message.answer(
            f"📊 Анализ пароля:\n\n"
            f"Уровень сложности: {bold(strength.upper())}\n"
            f"Описание: {description}\n\n"
            f"Длина: {len(password)} символов",
            reply_markup=get_main_keyboard()
        )
    except Exception as e:
        logger.error(f"Ошибка проверки пароля: {e}")
        await message.answer("❌ Ошибка при проверке пароля")


@router.message(Command("help"))
async def cmd_help(message: Message):
    """Обработчик команды /help"""
    help_text = """
🔐 *Справка по командам бота*

*Основные команды:*

/start - Запуск бота и вход в систему
  При первом использовании установит мастер-пароль
  При последующих - запросит мастер-пароль для входа

/generate [длина] [уровень] - Генерация пароля
  Примеры:
  • /generate 16 сложный
  • /generate 12 средний
  • /generate 8 простой
  • /generate (интерактивный режим)
  
  Уровни сложности:
  • простой - только буквы и цифры
  • средний - буквы, цифры и спецсимволы
  • сложный - все символы без неоднозначных (l, I, 1, O, 0)

/save [название] - Сохранить последний сгенерированный пароль
  Пример: /save gmail
  Пароль будет зашифрован и сохранен в базе данных

/get [название] - Получить сохраненный пароль
  Пример: /get gmail
  Пароль будет показан и автоматически удален через 60 секунд

/list - Показать список всех сохраненных паролей
  Отображает только названия, без содержимого

/check [пароль] - Проверить сложность пароля
  Пример: /check MyPassword123!
  Оценит пароль и даст рекомендации

/help - Показать эту справку

*Безопасность:*
• Мастер-пароль хешируется через Argon2
• Все пароли шифруются перед сохранением
• Ключ шифрования генерируется из мастер-пароля через PBKDF2
• Сессия активна до перезапуска бота

*Важно:*
⚠️ Запомните мастер-пароль! Без него невозможно восстановить пароли.
"""
    
    await message.answer(help_text, reply_markup=get_main_keyboard())


@router.message(F.text == "❌ Отмена")
async def cancel_handler(message: Message, state: FSMContext):
    """Обработчик отмены"""
    await state.clear()
    await message.answer("❌ Операция отменена", reply_markup=get_main_keyboard())


@router.message()
async def unknown_message(message: Message):
    """Обработчик неизвестных сообщений"""
    await message.answer(
        "❓ Неизвестная команда.\n"
        "Используйте /help для списка доступных команд."
    )

