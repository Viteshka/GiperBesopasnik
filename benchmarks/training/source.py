"""Образец для статического анализа. Учебные конструкции недостижимы при запуске."""
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    import pickle
    password = "TRAINING_ONLY"
    def inspect(value):
        return eval(value)
