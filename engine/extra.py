import base64
import bz2
import codecs
import gzip
import hashlib
import html
import json
import os
import zlib


EXTRA_MODES = {
    "base16", "base36", "base58", "base62", "base64url", "ascii85",
    "utf8_decimal", "utf16_hex", "utf32_hex", "punycode", "json_escape",
    "unicode_escape", "xml", "octal", "gzip_base64", "zlib_base64",
    "bz2_base64", "braille", "pigpen", "xor", "rc4", "aes_gcm",
}


def _normalize(mode):
    return mode.strip().lower().replace("-", "_").replace(" ", "_")


def _bytes_to_int(data):
    return int.from_bytes(data, "big") if data else 0


def _int_to_bytes(value):
    if value == 0:
        return b"\x00"
    length = (value.bit_length() + 7) // 8
    return value.to_bytes(length, "big")


def _base_n_encode(data, alphabet):
    if not data:
        return ""
    value = _bytes_to_int(data)
    encoded = ""
    while value:
        value, remainder = divmod(value, len(alphabet))
        encoded = alphabet[remainder] + encoded
    leading = len(data) - len(data.lstrip(b"\x00"))
    return alphabet[0] * leading + encoded


def _base_n_decode(text, alphabet):
    if not text:
        return b""
    value = 0
    for char in text:
        if char not in alphabet:
            raise ValueError(f"Invalid character for base-{len(alphabet)} data.")
        value = value * len(alphabet) + alphabet.index(char)
    decoded = _int_to_bytes(value)
    leading = len(text) - len(text.lstrip(alphabet[0]))
    return b"\x00" * leading + decoded.lstrip(b"\x00")


def _xor_bytes(data, key):
    if not key:
        raise ValueError("A key is required for XOR.")
    key_bytes = key.encode("utf-8")
    return bytes(value ^ key_bytes[index % len(key_bytes)] for index, value in enumerate(data))


def _rc4(data, key):
    if not key:
        raise ValueError("A key is required for RC4.")
    key_bytes = key.encode("utf-8")
    schedule = list(range(256))
    j = 0
    for i in range(256):
        j = (j + schedule[i] + key_bytes[i % len(key_bytes)]) % 256
        schedule[i], schedule[j] = schedule[j], schedule[i]
    i = j = 0
    output = bytearray()
    for value in data:
        i = (i + 1) % 256
        j = (j + schedule[i]) % 256
        schedule[i], schedule[j] = schedule[j], schedule[i]
        output.append(value ^ schedule[(schedule[i] + schedule[j]) % 256])
    return bytes(output)


def _aes_gcm_encrypt(message, key):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as error:
        raise ValueError("AES-GCM support is not installed.") from error

    if not key:
        raise ValueError("A passphrase is required for AES-GCM.")

    salt = os.urandom(16)
    nonce = os.urandom(12)
    derived = hashlib.pbkdf2_hmac(
        "sha256", key.encode("utf-8"), salt, 200_000, dklen=32
    )
    encrypted = AESGCM(derived).encrypt(nonce, message.encode("utf-8"), None)
    return base64.b64encode(salt + nonce + encrypted).decode("ascii")


def _aes_gcm_decrypt(message, key):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as error:
        raise ValueError("AES-GCM support is not installed.") from error

    if not key:
        raise ValueError("A passphrase is required for AES-GCM.")

    try:
        payload = base64.b64decode(message, validate=True)
        salt, nonce, encrypted = payload[:16], payload[16:28], payload[28:]
        derived = hashlib.pbkdf2_hmac(
            "sha256", key.encode("utf-8"), salt, 200_000, dklen=32
        )
        return AESGCM(derived).decrypt(nonce, encrypted, None).decode("utf-8")
    except Exception as error:
        raise ValueError("Invalid AES-GCM data or passphrase.") from error


def _braille_table():
    letters = "abcdefghijklmnopqrstuvwxyz"
    dot_groups = [
        (1,), (1, 2), (1, 4), (1, 4, 5), (1, 5),
        (1, 2, 4), (1, 2, 4, 5), (1, 2, 5), (2, 4), (2, 4, 5),
        (1, 3), (1, 2, 3), (1, 3, 4), (1, 3, 4, 5), (1, 3, 5),
        (1, 2, 3, 4), (1, 2, 3, 4, 5), (1, 2, 3, 5),
        (2, 3, 4), (2, 3, 4, 5), (1, 3, 6), (1, 2, 3, 6),
        (2, 4, 5, 6), (1, 3, 4, 6), (1, 3, 4, 5, 6),
        (1, 3, 5, 6),
    ]
    patterns = [
        chr(0x2800 + sum(1 << (dot - 1) for dot in dots))
        for dots in dot_groups
    ]
    return dict(zip(letters, patterns))


def encode_braille(message):
    table = _braille_table()
    result = []
    number_mode = False
    for char in message.lower():
        if char == " ":
            result.append("\u2800")
            number_mode = False
        elif char in table:
            result.append(table[char])
        elif char.isdigit():
            if not number_mode:
                result.append("\u283c")
                number_mode = True
            result.append(table["jabcdefghi"[int(char)]])
        else:
            raise ValueError(f"Unsupported Braille character: {char}")
    return "".join(result)


def decode_braille(message):
    table = _braille_table()
    reverse = {value: key for key, value in table.items()}
    result = []
    number_mode = False
    for char in message:
        if char == "\u2800":
            result.append(" ")
            number_mode = False
        elif char == "\u283c":
            number_mode = True
        elif char in reverse:
            letter = reverse[char]
            if number_mode:
                result.append("jabcdefghi".index(letter))
            else:
                result.append(letter.upper())
        else:
            raise ValueError(f"Unsupported Braille symbol: {char}")
    return "".join(str(item) if isinstance(item, int) else item for item in result)


PIGPEN = {
    "A": "\u239b", "B": "\u239c", "C": "\u239d", "D": "\u239e",
    "E": "\u239f", "F": "\u23a0", "G": "\u23a1", "H": "\u23a2",
    "I": "\u23a3", "J": "\u25a1", "K": "\u25a1\u2022",
    "L": "\u25a1\u2022\u2022", "M": "\u25a1\u2022\u2022\u2022",
    "N": "\u25a1\u2022\u2022\u2022\u2022",
    "O": "\u25c7", "P": "\u25c7\u2022", "Q": "\u25c7\u2022\u2022",
    "R": "\u25c7\u2022\u2022\u2022", "S": "\u25c7\u2022\u2022\u2022\u2022",
    "T": "\u25cf", "U": "\u25cf\u2022", "V": "\u25cf\u2022\u2022",
    "W": "\u25cf\u2022\u2022\u2022", "X": "\u25cf\u2022\u2022\u2022\u2022",
    "Y": "\u25c9", "Z": "\u25c9\u2022",
}


def encode_pigpen(message):
    result = []
    for char in message.upper():
        if char == " ":
            result.append("/")
        elif char in PIGPEN:
            result.append(PIGPEN[char])
        else:
            raise ValueError(f"Unsupported Pigpen character: {char}")
    return " ".join(result)


def decode_pigpen(message):
    reverse = {value: key for key, value in PIGPEN.items()}
    result = []
    for token in message.split():
        if token == "/":
            result.append(" ")
        elif token in reverse:
            result.append(reverse[token])
        else:
            raise ValueError(f"Unsupported Pigpen symbol: {token}")
    return "".join(result)


def encode(message, mode, key=None):
    mode = _normalize(mode)
    data = message.encode("utf-8")

    if mode == "base16":
        return data.hex().upper()
    if mode == "base36":
        return _base_n_encode(data, "0123456789abcdefghijklmnopqrstuvwxyz")
    if mode == "base58":
        return _base_n_encode(data, "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
    if mode == "base62":
        return _base_n_encode(data, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
    if mode == "base64url":
        return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")
    if mode == "ascii85":
        return base64.a85encode(data).decode("ascii")
    if mode == "utf8_decimal":
        return " ".join(str(value) for value in data)
    if mode == "utf16_hex":
        return message.encode("utf-16-be").hex().upper()
    if mode == "utf32_hex":
        return message.encode("utf-32-be").hex().upper()
    if mode == "punycode":
        return message.encode("punycode").decode("ascii")
    if mode == "json_escape":
        return json.dumps(message, ensure_ascii=True)
    if mode == "unicode_escape":
        return message.encode("unicode_escape").decode("ascii")
    if mode == "xml":
        return html.escape(message, quote=True)
    if mode == "octal":
        return " ".join(f"{value:03o}" for value in data)
    if mode == "gzip_base64":
        return base64.b64encode(gzip.compress(data)).decode("ascii")
    if mode == "zlib_base64":
        return base64.b64encode(zlib.compress(data)).decode("ascii")
    if mode == "bz2_base64":
        return base64.b64encode(bz2.compress(data)).decode("ascii")
    if mode == "braille":
        return encode_braille(message)
    if mode == "pigpen":
        return encode_pigpen(message)
    if mode == "xor":
        return base64.b64encode(_xor_bytes(data, key)).decode("ascii")
    if mode == "rc4":
        return base64.b64encode(_rc4(data, key)).decode("ascii")
    if mode == "aes_gcm":
        return _aes_gcm_encrypt(message, key)
    raise ValueError(f"Unsupported extra encoding format: {mode}")


def decode(message, mode, key=None):
    mode = _normalize(mode)

    if mode == "base16":
        return bytes.fromhex(message).decode("utf-8")
    if mode == "base36":
        return _base_n_decode(message.strip(), "0123456789abcdefghijklmnopqrstuvwxyz").decode("utf-8")
    if mode == "base58":
        return _base_n_decode(message.strip(), "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz").decode("utf-8")
    if mode == "base62":
        return _base_n_decode(message.strip(), "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz").decode("utf-8")
    if mode == "base64url":
        padded = message.strip() + "=" * (-len(message.strip()) % 4)
        return base64.urlsafe_b64decode(padded).decode("utf-8")
    if mode == "ascii85":
        return base64.a85decode(message.encode("ascii")).decode("utf-8")
    if mode == "utf8_decimal":
        return bytes(int(value) for value in message.split()).decode("utf-8")
    if mode == "utf16_hex":
        return bytes.fromhex(message).decode("utf-16-be")
    if mode == "utf32_hex":
        return bytes.fromhex(message).decode("utf-32-be")
    if mode == "punycode":
        return message.encode("ascii").decode("punycode")
    if mode == "json_escape":
        value = json.loads(message)
        if not isinstance(value, str):
            raise ValueError("JSON escape must contain a string.")
        return value
    if mode == "unicode_escape":
        return codecs.decode(message, "unicode_escape")
    if mode == "xml":
        return html.unescape(message)
    if mode == "octal":
        return bytes(int(value, 8) for value in message.split()).decode("utf-8")
    if mode == "gzip_base64":
        return gzip.decompress(base64.b64decode(message)).decode("utf-8")
    if mode == "zlib_base64":
        return zlib.decompress(base64.b64decode(message)).decode("utf-8")
    if mode == "bz2_base64":
        return bz2.decompress(base64.b64decode(message)).decode("utf-8")
    if mode == "braille":
        return decode_braille(message)
    if mode == "pigpen":
        return decode_pigpen(message)
    if mode == "xor":
        return _xor_bytes(base64.b64decode(message), key).decode("utf-8")
    if mode == "rc4":
        return _rc4(base64.b64decode(message), key).decode("utf-8")
    if mode == "aes_gcm":
        return _aes_gcm_decrypt(message, key)
    raise ValueError(f"Unsupported extra decoding format: {mode}")
