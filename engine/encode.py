
import base64
import html
import quopri
import math
import string
from urllib.parse import quote


# ==================================================
# 1. MORSE CODE
# ==================================================

MORSE_CODES = {
    "A": ".-", "B": "-...", "C": "-.-.", "D": "-..",
    "E": ".", "F": "..-.", "G": "--.", "H": "....",
    "I": "..", "J": ".---", "K": "-.-", "L": ".-..",
    "M": "--", "N": "-.", "O": "---", "P": ".--.",
    "Q": "--.-", "R": ".-.", "S": "...", "T": "-",
    "U": "..-", "V": "...-", "W": ".--", "X": "-..-",
    "Y": "-.--", "Z": "--..",
    "0": "-----", "1": ".----", "2": "..---",
    "3": "...--", "4": "....-", "5": ".....",
    "6": "-....", "7": "--...", "8": "---..", "9": "----.",
    ".": ".-.-.-", ",": "--..--", "?": "..--..",
    "!": "-.-.--", "/": "-..-.", "(": "-.--.",
    ")": "-.--.-", "&": ".-...", ":": "---...",
    ";": "-.-.-.", "=": "-...-", "+": ".-.-.",
    "-": "-....-", "_": "..--.-", '"': ".-..-.",
    "'": ".----.", "$": "...-..-", "@": ".--.-.",
}


def encode_morse(message):
    words = []
    for word in message.upper().split():
        codes = []
        for char in word:
            if char not in MORSE_CODES:
                raise ValueError(f"Unsupported Morse character: {char}")
            codes.append(MORSE_CODES[char])
        words.append(" ".join(codes))
    return " / ".join(words)


# ==================================================
# 2. BINARY (UTF-8)
# ==================================================

def encode_binary(message):
    return " ".join(f"{byte:08b}" for byte in message.encode("utf-8"))


# ==================================================
# 3. BASE64
# ==================================================

def encode_base64(message):
    return base64.b64encode(message.encode("utf-8")).decode("ascii")


# ==================================================
# 4. HEXADECIMAL
# ==================================================

def encode_hex(message):
    return message.encode("utf-8").hex().upper()


# ==================================================
# 5. CAESAR CIPHER
# ==================================================

def encode_caesar(message, shift=3):
    if not isinstance(shift, int):
        raise ValueError("Caesar shift must be an integer.")

    result = []
    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
        else:
            result.append(char)
    return "".join(result)


# ==================================================
# 6. ROT13
# ==================================================

def encode_rot13(message):
    return encode_caesar(message, 13)


# ==================================================
# 7. ASCII / UNICODE CODE POINTS
# ==================================================

def encode_ascii(message):
    return " ".join(str(ord(char)) for char in message)


# ==================================================
# 8. URL ENCODING
# ==================================================

def encode_url(message):
    return quote(message, safe="")


# ==================================================
# 9. HTML ENTITIES
# ==================================================

def encode_html(message):
    return html.escape(message, quote=True)


# ==================================================
# 10. VIGENERE CIPHER
# ==================================================

def encode_vigenere(message, key):
    if not key or not key.isascii() or not key.isalpha():
        raise ValueError("Vigenere key must contain ASCII letters only.")

    result = []
    key_index = 0

    for char in message:
        if char.isascii() and char.isalpha():
            shift = ord(key[key_index % len(key)].upper()) - ord("A")
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base + shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 11. BACON'S CIPHER
# ==================================================

BACON_ALPHABET = "ABCDEFGHIKLMNOPQRSTUWXYZ"


def encode_bacon(message):
    result = []

    for char in message.upper():
        if char.isspace():
            result.append("/")
            continue

        if char in ("J", "V"):
            char = {"J": "I", "V": "U"}[char]

        if char not in BACON_ALPHABET:
            raise ValueError(f"Unsupported Bacon character: {char}")

        value = BACON_ALPHABET.index(char)
        result.append(f"{value:05b}".replace("0", "A").replace("1", "B"))

    return " ".join(result)


# ==================================================
# 12. NATO PHONETIC ALPHABET
# ==================================================

NATO = {
    "A": "ALPHA", "B": "BRAVO", "C": "CHARLIE",
    "D": "DELTA", "E": "ECHO", "F": "FOXTROT",
    "G": "GOLF", "H": "HOTEL", "I": "INDIA",
    "J": "JULIETT", "K": "KILO", "L": "LIMA",
    "M": "MIKE", "N": "NOVEMBER", "O": "OSCAR",
    "P": "PAPA", "Q": "QUEBEC", "R": "ROMEO",
    "S": "SIERRA", "T": "TANGO", "U": "UNIFORM",
    "V": "VICTOR", "W": "WHISKEY", "X": "XRAY",
    "Y": "YANKEE", "Z": "ZULU",
}


def encode_nato(message):
    result = []

    for char in message.upper():
        if char == " ":
            result.append("/")
        elif char in NATO:
            result.append(NATO[char])
        elif char.isdigit():
            result.append(char)
        else:
            raise ValueError(f"Unsupported NATO character: {char}")

    return " ".join(result)


# ==================================================
# 13. ATBASH CIPHER
# ==================================================

def encode_atbash(message):
    result = []

    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr(base + 25 - (ord(char) - base)))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 14. A1Z26 CIPHER
# ==================================================

def encode_a1z26(message):
    result = []

    for char in message.upper():
        if char.isascii() and char.isalpha():
            result.append(str(ord(char) - ord("A") + 1))
        elif char.isspace():
            result.append("/")
        else:
            raise ValueError(f"Unsupported A1Z26 character: {char}")

    return " ".join(result)


# ==================================================
# 15. RAIL FENCE CIPHER
# ==================================================

def encode_rail_fence(message, rails=3):
    if not isinstance(rails, int) or rails < 2:
        raise ValueError("Rail Fence requires at least 2 rails.")

    if rails >= len(message) or not message:
        return message

    fence = [[] for _ in range(rails)]
    row = 0
    direction = 1

    for char in message:
        fence[row].append(char)

        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1

        row += direction

    return "".join(char for rail in fence for char in rail)


# ==================================================
# 16. AFFINE CIPHER
# ==================================================

def encode_affine(message, a=5, b=8):
    if not isinstance(a, int) or not isinstance(b, int):
        raise ValueError("Affine keys must be integers.")

    if math.gcd(a, 26) != 1:
        raise ValueError("Affine key 'a' must be coprime with 26.")

    result = []

    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            x = ord(char) - base
            result.append(chr((a * x + b) % 26 + base))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 17. KEYBOARD SHIFT CIPHER
# ==================================================

KEYBOARD_ROWS = {
    "left": [
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ],
    "right": [
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ],
}


def encode_keyboard_shift(message, direction="right"):
    direction = direction.lower()

    if direction not in ("left", "right"):
        raise ValueError("Keyboard direction must be 'left' or 'right'.")

    result = []

    for char in message:
        lower = char.lower()
        replacement = char

        for row in KEYBOARD_ROWS[direction]:
            if lower in row:
                index = row.index(lower)

                if direction == "right":
                    new_index = (index + 1) % len(row)
                else:
                    new_index = (index - 1) % len(row)

                replacement = row[new_index]
                if char.isupper():
                    replacement = replacement.upper()
                break

        result.append(replacement)

    return "".join(result)


# ==================================================
# 18. TAP CODE
# Uses a 5x5 grid, merging C and K.
# ==================================================

TAP_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


def encode_tap(message):
    result = []

    for char in message.upper():
        if char.isspace():
            result.append("/")
            continue

        if char == "K":
            char = "C"

        if char not in TAP_ALPHABET:
            raise ValueError(f"Unsupported Tap Code character: {char}")

        index = TAP_ALPHABET.index(char)
        row = index // 5 + 1
        col = index % 5 + 1
        result.append(f"{row}.{col}")

    return " ".join(result)


# ==================================================
# 19. SCYTALE CIPHER
# ==================================================

def encode_scytale(message, columns=3):
    if not isinstance(columns, int) or columns < 2:
        raise ValueError("Scytale columns must be at least 2.")

    return "".join(message[i::columns] for i in range(columns))


# ==================================================
# 20. BEAUFORT CIPHER
# ==================================================

def encode_beaufort(message, key):
    if not key or not key.isascii() or not key.isalpha():
        raise ValueError("Beaufort key must contain ASCII letters only.")

    result = []
    key_index = 0

    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            text_value = ord(char.upper()) - ord("A")
            key_value = ord(key[key_index % len(key)].upper()) - ord("A")
            result.append(chr((key_value - text_value) % 26 + base))
            key_index += 1
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 21. REVERSE TEXT
# ==================================================

def encode_reverse(message):
    return message[::-1]


# ==================================================
# 22. BASE32
# ==================================================

def encode_base32(message):
    return base64.b32encode(message.encode("utf-8")).decode("ascii")


# ==================================================
# 23. BASE85
# ==================================================

def encode_base85(message):
    return base64.b85encode(message.encode("utf-8")).decode("ascii")


# ==================================================
# 24. QUOTED-PRINTABLE
# ==================================================

def encode_quoted_printable(message):
    return quopri.encodestring(
        message.encode("utf-8")
    ).decode("ascii")


# ==================================================
# 25. ROT47
# ==================================================

def encode_rot47(message):
    result = []

    for char in message:
        code = ord(char)

        if 33 <= code <= 126:
            result.append(chr(33 + (code - 33 + 47) % 94))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# MAIN ENCODER: DISPATCHER
# ==================================================

def encode(
    message,
    mode,
    key=None,
    shift=3,
    rails=3,
    a=5,
    b=8,
    direction="right",
    columns=3,
):
    mode = mode.strip().lower().replace("-", "_").replace(" ", "_")

    encoders = {
        "morse": lambda: encode_morse(message),
        "morse_code": lambda: encode_morse(message),

        "binary": lambda: encode_binary(message),
        "base64": lambda: encode_base64(message),
        "hex": lambda: encode_hex(message),
        "hexadecimal": lambda: encode_hex(message),

        "caesar": lambda: encode_caesar(message, shift),
        "caesar_cipher": lambda: encode_caesar(message, shift),
        "rot13": lambda: encode_rot13(message),

        "ascii": lambda: encode_ascii(message),
        "unicode": lambda: encode_ascii(message),
        "url": lambda: encode_url(message),
        "url_encoding": lambda: encode_url(message),
        "html": lambda: encode_html(message),
        "html_entities": lambda: encode_html(message),

        "vigenere": lambda: encode_vigenere(message, key or ""),
        "vigenere_cipher": lambda: encode_vigenere(message, key or ""),
        "bacon": lambda: encode_bacon(message),
        "bacon_cipher": lambda: encode_bacon(message),
        "nato": lambda: encode_nato(message),
        "nato_alphabet": lambda: encode_nato(message),

        "atbash": lambda: encode_atbash(message),
        "atbash_cipher": lambda: encode_atbash(message),
        "a1z26": lambda: encode_a1z26(message),
        "rail_fence": lambda: encode_rail_fence(message, rails),
        "rail_fence_cipher": lambda: encode_rail_fence(message, rails),
        "affine": lambda: encode_affine(message, a, b),
        "affine_cipher": lambda: encode_affine(message, a, b),
        "keyboard_shift": lambda: encode_keyboard_shift(message, direction),
        "tap": lambda: encode_tap(message),
        "tap_code": lambda: encode_tap(message),
        "scytale": lambda: encode_scytale(message, columns),
        "scytale_cipher": lambda: encode_scytale(message, columns),
        "beaufort": lambda: encode_beaufort(message, key or ""),
        "beaufort_cipher": lambda: encode_beaufort(message, key or ""),
        "reverse": lambda: encode_reverse(message),
        "reverse_text": lambda: encode_reverse(message),
        "base32": lambda: encode_base32(message),
        "base85": lambda: encode_base85(message),
        "quoted_printable": lambda: encode_quoted_printable(message),
        "rot47": lambda: encode_rot47(message),
    }

    if mode not in encoders:
        raise ValueError(f"Unsupported encoding format: {mode}")

    return encoders[mode]()


