
import base64
import binascii
import html
import math
import quopri
import re
from urllib.parse import unquote


# ==================================================
# 1. MORSE CODE
# ==================================================

MORSE_CODES = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D",
    ".": "E", "..-.": "F", "--.": "G", "....": "H",
    "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P",
    "--.-": "Q", ".-.": "R", "...": "S", "-": "T",
    "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z",
    "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5",
    "-....": "6", "--...": "7", "---..": "8",
    "----.": "9",
    ".-.-.-": ".", "--..--": ",", "..--..": "?",
    "-.-.--": "!", "-..-.": "/", "-.--.": "(",
    "-.--.-": ")", ".-...": "&", "---...": ":",
    "-.-.-.": ";", "-...-": "=", ".-.-.": "+",
    "-....-": "-", "..--.-": "_", ".-..-.": '"',
    ".----.": "'", "...-..-": "$", ".--.-.": "@",
}


def decode_morse(message):
    if not message.strip():
        return ""

    result = []

    for word in re.split(r"\s*/\s*", message.strip()):
        letters = []

        for code in word.split():
            if code not in MORSE_CODES:
                raise ValueError(f"Unknown Morse code: {code}")
            letters.append(MORSE_CODES[code])

        result.append("".join(letters))

    return " ".join(result)


# ==================================================
# 2. BINARY (UTF-8)
# ==================================================

def decode_binary(message):
    bits = message.strip()

    if not bits:
        return ""

    if re.search(r"[^01\s]", bits):
        raise ValueError("Binary can contain only 0 and 1.")

    if any(char.isspace() for char in bits):
        groups = bits.split()
        if any(len(group) != 8 for group in groups):
            raise ValueError("Each binary group must contain 8 bits.")
    else:
        if len(bits) % 8:
            raise ValueError("Binary length must be a multiple of 8 bits.")
        groups = [bits[i:i + 8] for i in range(0, len(bits), 8)]

    try:
        return bytes(int(group, 2) for group in groups).decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Binary does not represent valid UTF-8 text.") from error


# ==================================================
# 3. BASE64
# ==================================================

def decode_base64(message):
    cleaned = re.sub(r"\s+", "", message)

    try:
        data = base64.b64decode(cleaned, validate=True)
        return data.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as error:
        raise ValueError("Invalid Base64 or decoded data is not UTF-8 text.") from error


# ==================================================
# 4. HEXADECIMAL
# ==================================================

def decode_hex(message):
    cleaned = re.sub(r"\s+", "", message)

    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]

    if not cleaned:
        return ""

    if not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        raise ValueError("Hexadecimal can contain only 0-9 and A-F.")

    if len(cleaned) % 2:
        raise ValueError("Hexadecimal must contain pairs of digits.")

    try:
        return bytes.fromhex(cleaned).decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("Hexadecimal does not represent valid UTF-8 text.") from error


# ==================================================
# 5. CAESAR CIPHER
# ==================================================

def decode_caesar(message, shift=3):
    if not isinstance(shift, int):
        raise ValueError("Caesar shift must be an integer.")

    result = []

    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base - shift) % 26 + base))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 6. ROT13
# ==================================================

def decode_rot13(message):
    return decode_caesar(message, 13)


# ==================================================
# 7. ASCII / UNICODE
# ==================================================

def decode_ascii(message):
    if not message.strip():
        return ""

    try:
        numbers = [int(n) for n in message.split()]

        if any(
            n < 0 or n > 0x10FFFF or 0xD800 <= n <= 0xDFFF
            for n in numbers
        ):
            raise ValueError

        return "".join(chr(n) for n in numbers)

    except ValueError as error:
        raise ValueError(
            "Enter valid decimal Unicode character codes separated by spaces."
        ) from error


# ==================================================
# 8. URL ENCODING
# ==================================================

def decode_url(message):
    try:
        if re.search(r"%(?![0-9a-fA-F]{2})", message):
            raise ValueError("Invalid percent-encoded URL sequence.")

        return unquote(message, encoding="utf-8", errors="strict")
    except UnicodeDecodeError as error:
        raise ValueError("URL data is not valid UTF-8.") from error


# ==================================================
# 9. HTML ENTITIES
# ==================================================

def decode_html(message):
    return html.unescape(message)


# ==================================================
# 10. VIGENERE CIPHER
# ==================================================

def decode_vigenere(message, key):
    if not key or not key.isascii() or not key.isalpha():
        raise ValueError("Vigenere key must contain ASCII letters only.")

    result = []
    key_index = 0

    for char in message:
        if char.isascii() and char.isalpha():
            shift = ord(key[key_index % len(key)].upper()) - ord("A")
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr((ord(char) - base - shift) % 26 + base))
            key_index += 1
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 11. BACON'S CIPHER
# ==================================================

BACON_ALPHABET = "ABCDEFGHIKLMNOPQRSTUWXYZ"


def decode_bacon(message):
    result = []

    for token in message.upper().split():
        if token == "/":
            result.append(" ")
            continue

        if not re.fullmatch(r"[AB]{5}", token):
            raise ValueError(
                "Bacon's cipher needs groups of five A/B letters, separated by spaces."
            )

        value = int(token.replace("A", "0").replace("B", "1"), 2)

        if value >= len(BACON_ALPHABET):
            raise ValueError(f"Invalid Bacon group: {token}")

        result.append(BACON_ALPHABET[value])

    return "".join(result)


# ==================================================
# 12. NATO PHONETIC ALPHABET
# ==================================================

NATO = {
    "ALPHA": "A", "BRAVO": "B", "CHARLIE": "C",
    "DELTA": "D", "ECHO": "E", "FOXTROT": "F",
    "GOLF": "G", "HOTEL": "H", "INDIA": "I",
    "JULIETT": "J", "KILO": "K", "LIMA": "L",
    "MIKE": "M", "NOVEMBER": "N", "OSCAR": "O",
    "PAPA": "P", "QUEBEC": "Q", "ROMEO": "R",
    "SIERRA": "S", "TANGO": "T", "UNIFORM": "U",
    "VICTOR": "V", "WHISKEY": "W", "XRAY": "X",
    "YANKEE": "Y", "ZULU": "Z",
}


def decode_nato(message):
    result = []

    for word in message.split():
        upper = word.upper()

        if upper in NATO:
            result.append(NATO[upper])
        elif word == "/":
            result.append(" ")
        elif word.isdigit():
            result.append(word)
        else:
            raise ValueError(f"Unknown NATO word: {word}")

    return "".join(result)


# ==================================================
# 13. ATBASH
# ==================================================

def decode_atbash(message):
    result = []

    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            result.append(chr(base + 25 - (ord(char) - base)))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 14. A1Z26
# ==================================================

def decode_a1z26(message):
    if not message.strip():
        return ""

    result = []

    for token in message.split():
        if token == "/":
            result.append(" ")
        elif token.isdigit() and 1 <= int(token) <= 26:
            result.append(chr(ord("A") + int(token) - 1))
        else:
            raise ValueError(f"Invalid A1Z26 value: {token}")

    return "".join(result)


# ==================================================
# 15. RAIL FENCE
# ==================================================

def decode_rail_fence(message, rails=3):
    if not isinstance(rails, int) or rails < 2:
        raise ValueError("Rail Fence requires at least 2 rails.")

    length = len(message)

    if rails >= length or not message:
        return message

    pattern = []
    row = 0
    direction = 1

    for _ in message:
        pattern.append(row)

        if row == 0:
            direction = 1
        elif row == rails - 1:
            direction = -1

        row += direction

    counts = [pattern.count(r) for r in range(rails)]
    fence = []
    index = 0

    for count in counts:
        fence.append(list(message[index:index + count]))
        index += count

    positions = [0] * rails
    result = []

    for row in pattern:
        result.append(fence[row][positions[row]])
        positions[row] += 1

    return "".join(result)


# ==================================================
# 16. AFFINE
# ==================================================

def decode_affine(message, a=5, b=8):
    if not isinstance(a, int) or not isinstance(b, int):
        raise ValueError("Affine keys must be integers.")

    if math.gcd(a, 26) != 1:
        raise ValueError("Affine key 'a' must be coprime with 26.")

    inverse = pow(a, -1, 26)
    result = []

    for char in message:
        if char.isascii() and char.isalpha():
            base = ord("A") if char.isupper() else ord("a")
            y = ord(char) - base
            result.append(chr(((y - b) * inverse) % 26 + base))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# 17. KEYBOARD SHIFT
# Matches the encoder's row-wrapping convention.
# ==================================================

KEYBOARD_ROWS = ("qwertyuiop", "asdfghjkl", "zxcvbnm")


def decode_keyboard_shift(message, direction="right"):
    direction = direction.lower()

    if direction not in ("left", "right"):
        raise ValueError("Keyboard direction must be 'left' or 'right'.")

    # Undo the direction used during encoding.
    undo_direction = "left" if direction == "right" else "right"
    result = []

    for char in message:
        lower = char.lower()
        replacement = char

        for row in KEYBOARD_ROWS:
            if lower in row:
                index = row.index(lower)
                new_index = (
                    (index - 1) % len(row)
                    if undo_direction == "left"
                    else (index + 1) % len(row)
                )
                replacement = row[new_index]

                if char.isupper():
                    replacement = replacement.upper()
                break

        result.append(replacement)

    return "".join(result)


# ==================================================
# 18. TAP CODE
# ==================================================

TAP_ALPHABET = "ABCDEFGHIKLMNOPQRSTUVWXYZ"


def decode_tap(message):
    result = []

    for token in message.split():
        if token == "/":
            result.append(" ")
            continue

        match = re.fullmatch(r"([1-5])[.,]([1-5])", token)

        if not match:
            raise ValueError(f"Invalid Tap Code coordinate: {token}")

        row, col = map(int, match.groups())
        result.append(TAP_ALPHABET[(row - 1) * 5 + col - 1])

    return "".join(result)


# ==================================================
# 19. SCYTALE
# Matches the encoder's column-slicing convention.
# ==================================================

def decode_scytale(message, columns=3):
    if not isinstance(columns, int) or columns < 2:
        raise ValueError("Scytale columns must be at least 2.")

    length = len(message)

    if not length:
        return ""

    columns = min(columns, length)
    short_length, extra = divmod(length, columns)
    chunks = []
    index = 0

    for col in range(columns):
        chunk_length = short_length + (1 if col < extra else 0)
        chunks.append(message[index:index + chunk_length])
        index += chunk_length

    result = []

    for row in range(short_length + (1 if extra else 0)):
        for col, chunk in enumerate(chunks):
            if row < len(chunk):
                result.append(chunk[row])

    return "".join(result)


# ==================================================
# 20. BEAUFORT
# ==================================================

def decode_beaufort(message, key):
    # Beaufort is reciprocal: the same operation encodes and decodes.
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

def decode_reverse(message):
    return message[::-1]


# ==================================================
# 22. BASE32
# ==================================================

def decode_base32(message):
    try:
        data = base64.b32decode(re.sub(r"\s+", "", message), casefold=True)
        return data.decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as error:
        raise ValueError("Invalid Base32 or decoded data is not UTF-8 text.") from error


# ==================================================
# 23. BASE85
# ==================================================

def decode_base85(message):
    try:
        return base64.b85decode(message.encode("ascii")).decode("utf-8")
    except (ValueError, UnicodeEncodeError, UnicodeDecodeError) as error:
        raise ValueError("Invalid Base85 or decoded data is not UTF-8 text.") from error


# ==================================================
# 24. QUOTED-PRINTABLE
# ==================================================

def decode_quoted_printable(message):
    try:
        return quopri.decodestring(message.encode("ascii")).decode("utf-8")
    except (UnicodeEncodeError, UnicodeDecodeError) as error:
        raise ValueError("Invalid Quoted-Printable or UTF-8 data.") from error


# ==================================================
# 25. ROT47
# ==================================================

def decode_rot47(message):
    # ROT47 is its own inverse.
    result = []

    for char in message:
        code = ord(char)

        if 33 <= code <= 126:
            result.append(chr(33 + (code - 33 + 47) % 94))
        else:
            result.append(char)

    return "".join(result)


# ==================================================
# MAIN DECODER
# ==================================================

def decode(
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

    decoders = {
        "morse": lambda: decode_morse(message),
        "morse_code": lambda: decode_morse(message),
        "binary": lambda: decode_binary(message),
        "base64": lambda: decode_base64(message),
        "hex": lambda: decode_hex(message),
        "hexadecimal": lambda: decode_hex(message),
        "caesar": lambda: decode_caesar(message, shift),
        "caesar_cipher": lambda: decode_caesar(message, shift),
        "rot13": lambda: decode_rot13(message),
        "ascii": lambda: decode_ascii(message),
        "unicode": lambda: decode_ascii(message),
        "url": lambda: decode_url(message),
        "url_encoding": lambda: decode_url(message),
        "html": lambda: decode_html(message),
        "html_entities": lambda: decode_html(message),
        "vigenere": lambda: decode_vigenere(message, key or ""),
        "vigenere_cipher": lambda: decode_vigenere(message, key or ""),
        "bacon": lambda: decode_bacon(message),
        "bacon_cipher": lambda: decode_bacon(message),
        "nato": lambda: decode_nato(message),
        "nato_alphabet": lambda: decode_nato(message),
        "atbash": lambda: decode_atbash(message),
        "atbash_cipher": lambda: decode_atbash(message),
        "a1z26": lambda: decode_a1z26(message),
        "rail_fence": lambda: decode_rail_fence(message, rails),
        "rail_fence_cipher": lambda: decode_rail_fence(message, rails),
        "affine": lambda: decode_affine(message, a, b),
        "affine_cipher": lambda: decode_affine(message, a, b),
        "keyboard_shift": lambda: decode_keyboard_shift(message, direction),
        "tap": lambda: decode_tap(message),
        "tap_code": lambda: decode_tap(message),
        "scytale": lambda: decode_scytale(message, columns),
        "scytale_cipher": lambda: decode_scytale(message, columns),
        "beaufort": lambda: decode_beaufort(message, key or ""),
        "beaufort_cipher": lambda: decode_beaufort(message, key or ""),
        "reverse": lambda: decode_reverse(message),
        "reverse_text": lambda: decode_reverse(message),
        "base32": lambda: decode_base32(message),
        "base85": lambda: decode_base85(message),
        "quoted_printable": lambda: decode_quoted_printable(message),
        "rot47": lambda: decode_rot47(message),
    }

    if mode not in decoders:
        raise ValueError(f"Unsupported decoding format: {mode}")

    return decoders[mode]()
