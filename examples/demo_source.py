"""Образец для статического анализа. Учебные конструкции недостижимы при запуске."""
import os
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    import pickle
    import subprocess


    def intentionally_unsafe(user_text, serialized_data, app):
        # Все значения вымышленные. Нужны, чтобы увидеть пять правил в JSON-отчете.
        api_key = "DEMO_NOT_A_REAL_KEY"
        eval(user_text)
        subprocess.run(user_text, shell=True)
        pickle.loads(serialized_data)
        app.run(debug=True)
        return api_key


def safer_example():
    # Переменная окружения не является захардкоженным секретом.
    return os.environ.get("APP_API_KEY")
