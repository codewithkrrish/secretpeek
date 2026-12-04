"""Normal code the scanner should leave alone."""

import hashlib
import uuid

# A placeholder is not a leak.
password = "changeme"

# A hash is not a secret (and the entropy rule knows it).
checksum = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

# Neither is a UUID.
request_id = "123e4567-e89b-12d3-a456-426614174000"

# Ordinary strings, ordinary code.
GREETING = "hello world"
MAX_RETRIES = 3


def greet(name: str) -> str:
    return f"{GREETING}, {name}!"


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def new_request_id() -> str:
    return str(uuid.uuid4())
