def read_hosts():
    with open("/etc/hosts", encoding="utf-8") as fh:
        return fh.read()
