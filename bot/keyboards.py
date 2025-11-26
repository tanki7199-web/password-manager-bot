"""
Клавиатуры для бота
"""
from aiogram.types import ReplyKeyboardMarkup, KeyboardButton, InlineKeyboardMarkup, InlineKeyboardButton


def get_level_keyboard() -> ReplyKeyboardMarkup:
    """Клавиатура для выбора уровня сложности"""
    keyboard = ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton(text="простой")],
            [KeyboardButton(text="средний")],
            [KeyboardButton(text="сложный")],
        ],
        resize_keyboard=True,
        one_time_keyboard=True
    )
    return keyboard


def get_cancel_keyboard() -> ReplyKeyboardMarkup:
    """Клавиатура с кнопкой отмены"""
    keyboard = ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton(text="❌ Отмена")],
        ],
        resize_keyboard=True,
        one_time_keyboard=True
    )
    return keyboard


def get_main_keyboard() -> ReplyKeyboardMarkup:
    """Основная клавиатура"""
    keyboard = ReplyKeyboardMarkup(
        keyboard=[
            [KeyboardButton(text="/help")],
            [KeyboardButton(text="/list"), KeyboardButton(text="/generate")],
        ],
        resize_keyboard=True
    )
    return keyboard


