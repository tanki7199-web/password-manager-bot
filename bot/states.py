"""
Состояния FSM для бота
"""
from aiogram.fsm.state import State, StatesGroup


class MasterPasswordStates(StatesGroup):
    """Состояния для работы с мастер-паролем"""
    waiting_for_new_password = State()  # Ожидание нового мастер-пароля
    waiting_for_password = State()  # Ожидание мастер-пароля для входа


class GenerateStates(StatesGroup):
    """Состояния для генерации пароля"""
    waiting_for_length = State()  # Ожидание длины пароля
    waiting_for_level = State()  # Ожидание уровня сложности


class SaveStates(StatesGroup):
    """Состояния для сохранения пароля"""
    waiting_for_name = State()  # Ожидание названия пароля


