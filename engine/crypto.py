import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


SALT_LENGTH = 16
PBKDF2_ITERATIONS = 480_000


def _derive_key(passkey, salt):
    if not passkey:
        raise ValueError("A passkey is required.")

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passkey.encode("utf-8")))


def encrypt_message(message, passkey):
    if not message:
        raise ValueError("Enter a message to encrypt.")

    salt = os.urandom(SALT_LENGTH)
    token = Fernet(_derive_key(passkey, salt)).encrypt(message.encode("utf-8"))
    payload = salt + token
    return base64.urlsafe_b64encode(payload).decode("ascii")


def decrypt_message(payload, passkey):
    if not payload:
        raise ValueError("Paste an encrypted message to decrypt.")

    try:
        decoded = base64.b64decode(
            payload.strip(),
            altchars=b"-_",
            validate=True,
        )
        if len(decoded) <= SALT_LENGTH:
            raise ValueError("Encrypted message is incomplete.")

        salt = decoded[:SALT_LENGTH]
        token = decoded[SALT_LENGTH:]
        return Fernet(_derive_key(passkey, salt)).decrypt(token).decode("utf-8")
    except (InvalidToken, UnicodeDecodeError, ValueError) as error:
        raise ValueError(
            "Could not decrypt this message. Check the payload and passkey."
        ) from error


def generate_private_passkey():
    return Fernet.generate_key().decode("ascii")
