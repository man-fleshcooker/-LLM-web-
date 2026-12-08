import hashlib

def file_digest(data):
    return hashlib.md5(data).hexdigest()
