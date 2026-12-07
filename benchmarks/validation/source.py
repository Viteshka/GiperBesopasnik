import subprocess
def execute(value):
    subprocess.run(value, shell=True)
class Server:
    def run(self, **kwargs): pass
Server().run(debug=True)
