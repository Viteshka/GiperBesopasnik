"""Контрольный файл без конструкций, на которые рассчитаны правила прототипа."""

import json
import os


def load_settings(text):
    settings = json.loads(text)
    token = os.environ.get("APP_TOKEN")
    return settings, token
