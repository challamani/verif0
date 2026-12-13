# Intentionally vulnerable sample for validating `zt-verify scan`. Never deploy.
import hashlib
import subprocess

import requests

API_KEY = "sk_live_1234567890abcdef"


def lookup(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = '%s'" % user_id)  # sql injection


def fingerprint(data):
    return hashlib.md5(data).hexdigest()


def fetch(url):
    return requests.get(url, verify=False)


def run(cmd):
    return subprocess.run(cmd, shell=True)
