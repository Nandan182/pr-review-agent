import os

def make_private(path):
    os.chmod(path, 0o600)
