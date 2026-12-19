"""Образец для статического анализа. Учебные конструкции недостижимы при запуске."""
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    import subprocess
    def execute(value):
        subprocess.run(value, shell=True)
    class Server:
        def run(self, **kwargs): pass
    Server().run(debug=True)
