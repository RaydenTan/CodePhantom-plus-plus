
import base64
import html
from urllib.parse import quote


# 1. MORSE CODE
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
    words = message.upper().split()
    encoded_words = []

    for word in words:
        codes = []
        for char in word:
            if char not in MORSE_CODES:
                raise ValueError(f"Unsupported Morse character: {char}")
            codes.append(MORSE_CODES[char])
        encoded_words.append(" ".join(codes))

    return " / ".join(encoded_words)


# 2. BINARY (UTF-8 bytes)
def encode_binary(message):
    return " ".join(f"{byte:08b}" for byte in message.encode("utf-8"))


# 3. BASE64
def encode_base64(message):
    return base64.b64encode(message.encode("utf-8")).decode("ascii")


# 4. HEXADECIMAL
def encode_hex(message):
    return message.encode("utf-8").hex().upper()


# 5. CAESAR CIPHER
def encode_caesar(message, shift=3):
    result = ""

    for char in message:
        if "A" <= char <= "Z":
            result += chr((ord(char) - ord("A") + shift) % 26 + ord("A"))
        elif "a" <= char <= "z":
            result += chr((ord(char) - ord("a") + shift) % 26 + ord("a"))
        else:
            result += char

    return result


# 6. ROT13
def encode_rot13(message):
    return encode_caesar(message, 13)


# 7. ASCII / UNICODE CODE POINTS
def encode_ascii(message):
    return " ".join(str(ord(char)) for char in message)


# 8. URL ENCODING
def encode_url(message):
    return quote(message, safe="")


# 9. HTML ENTITIES
def encode_html(message):
    return html.escape(message, quote=True)


# 10. VIGENERE CIPHER
def encode_vigenere(message, key):
    if not key or not key.isascii() or not key.isalpha():
        raise ValueError("Key must contain ASCII letters only.")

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


# 11. BACON'S CIPHER (traditional 24-letter alphabet)
def encode_bacon(message):
    alphabet = "ABCDEFGHIKLMNOPQRSTUWXYZ"
    result = []

    for char in message.upper():
        if char.isspace():
            result.append("/")
        elif char in ("J", "V"):
            # Traditional Bacon alphabet combines I/J and U/V.
            char = {"J": "I", "V": "U"}[char]
            value = alphabet.index(char)
            result.append(f"{value:05b}".replace("0", "A").replace("1", "B"))
        elif char in alphabet:
            value = alphabet.index(char)
            result.append(f"{value:05b}".replace("0", "A").replace("1", "B"))
        else:
            raise ValueError(f"Unsupported Bacon character: {char}")

    return " ".join(result)


# 12. NATO PHONETIC ALPHABET
def encode_nato(message):
    nato = {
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

    words = []

    for char in message.upper():
        if char == " ":
            words.append("/")
        elif char in nato:
            words.append(nato[char])
        elif char.isdigit():
            words.append(char)
        else:
            raise ValueError(f"Unsupported NATO character: {char}")

    return " ".join(words)


# MAIN ENCODER
def encode(message, mode, key=None, shift=3):
    mode = mode.strip().lower()

    encoders = {
        "morse": lambda: encode_morse(message),
        "binary": lambda: encode_binary(message),
        "base64": lambda: encode_base64(message),
        "hex": lambda: encode_hex(message),
        "hexadecimal": lambda: encode_hex(message),
        "caesar": lambda: encode_caesar(message, shift),
        "rot13": lambda: encode_rot13(message),
        "ascii": lambda: encode_ascii(message),
        "unicode": lambda: encode_ascii(message),
        "url": lambda: encode_url(message),
        "html": lambda: encode_html(message),
        "vigenere": lambda: encode_vigenere(message, key or ""),
        "bacon": lambda: encode_bacon(message),
        "nato": lambda: encode_nato(message),
    }

    if mode not in encoders:
        raise ValueError(f"Unsupported encoding format: {mode}")

    return encoders[mode]()

