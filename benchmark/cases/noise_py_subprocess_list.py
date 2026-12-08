import subprocess

def list_files():
    subprocess.run(["ls", "-l"], shell=False, check=False)
