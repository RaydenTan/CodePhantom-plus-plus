GROUPS = {
    "classic": {
        "title": "Classic Ciphers",
        "description": "Substitution, transposition, stream, and block cipher tools.",
        "icon": "C",
        "sections": [
            {
                "title": "Substitution",
                "tools": [
                    ("caesar", "Caesar Cipher"),
                    ("rot13", "ROT13"),
                    ("atbash", "Atbash"),
                    ("vigenere", "Vigenère"),
                    ("beaufort", "Beaufort"),
                    ("affine", "Affine"),
                    ("bacon", "Bacon"),
                    ("a1z26", "A1Z26"),
                    ("morse", "Morse Code"),
                    ("nato", "NATO Phonetic"),
                    ("tap_code", "Tap Code"),
                    ("braille", "Braille"),
                    ("pigpen", "Pigpen"),
                    ("rot47", "ROT47"),
                ],
            },
            {
                "title": "Transposition",
                "tools": [
                    ("rail_fence", "Rail Fence"),
                    ("scytale", "Scytale"),
                    ("reverse", "Reverse Text"),
                ],
            },
            {
                "title": "Stream",
                "tools": [
                    ("xor", "XOR"),
                    ("rc4", "RC4"),
                ],
            },
            {
                "title": "Block",
                "tools": [
                    ("aes_gcm", "AES-GCM"),
                ],
            },
        ],
    },
    "web": {
        "title": "Computer & Web Encoding",
        "description": "Binary, text, data, compression, and web-safe formats.",
        "icon": "W",
        "sections": [
            {
                "title": "Core encodings",
                "tools": [
                    ("binary", "Binary"),
                    ("base64", "Base64"),
                    ("base64url", "Base64URL"),
                    ("hex", "Hexadecimal"),
                    ("base16", "Base16"),
                    ("base32", "Base32"),
                    ("base36", "Base36"),
                    ("base58", "Base58"),
                    ("base62", "Base62"),
                    ("base85", "Base85"),
                    ("ascii85", "ASCII85"),
                    ("quoted_printable", "Quoted-Printable"),
                ],
            },
            {
                "title": "Text and web",
                "tools": [
                    ("url", "URL Encoding"),
                    ("html", "HTML Entities"),
                    ("xml", "XML Entities"),
                    ("ascii", "Unicode Code Points"),
                    ("utf8_decimal", "UTF-8 Decimal Bytes"),
                    ("utf16_hex", "UTF-16 Hex"),
                    ("utf32_hex", "UTF-32 Hex"),
                    ("punycode", "Punycode"),
                    ("json_escape", "JSON Escape"),
                    ("unicode_escape", "Unicode Escape"),
                    ("octal", "Octal Bytes"),
                ],
            },
            {
                "title": "Compression",
                "tools": [
                    ("gzip_base64", "Gzip + Base64"),
                    ("zlib_base64", "Zlib + Base64"),
                    ("bz2_base64", "Bzip2 + Base64"),
                ],
            },
        ],
    },
    "visual": {
        "title": "Visual & Scannable Codes",
        "description": "Generate and read modern two-dimensional and linear codes.",
        "icon": "Q",
        "sections": [
            {
                "title": "Two-dimensional",
                "tools": [
                    ("qr", "QR Code"),
                    ("datamatrix", "Data Matrix"),
                    ("aztec", "Aztec"),
                ],
            },
            {
                "title": "Linear",
                "tools": [
                    ("code128", "Code 128"),
                    ("ean13", "EAN-13"),
                    ("upca", "UPC-A"),
                    ("isbn", "ISBN-13"),
                ],
            },
        ],
    },
    "steg": {
        "title": "Image & Audio Steganography",
        "description": "Hide messages in pixels, PNG metadata, or WAV samples.",
        "icon": "S",
        "sections": [
            {
                "title": "Steganography",
                "tools": [
                    ("image_lsb", "Image LSB"),
                    ("image_metadata", "PNG Metadata"),
                    ("audio_lsb", "Audio LSB"),
                ],
            },
        ],
    },
    "geo": {
        "title": "Geo & Location Codes",
        "description": "Convert coordinates, geohashes, Plus Codes, and MGRS.",
        "icon": "G",
        "sections": [
            {
                "title": "Location formats",
                "tools": [
                    ("decimal_dms", "Decimal / DMS"),
                    ("geohash", "Geohash"),
                    ("plus_code", "Plus Code"),
                    ("mgrs", "MGRS"),
                ],
            },
        ],
    },
}


def get_tool_index():
    index = {}
    for group, details in GROUPS.items():
        for section in details["sections"]:
            for mode, name in section["tools"]:
                index[(group, mode)] = {
                    "mode": mode,
                    "name": name,
                    "section": section["title"],
                    "group": group,
                }
    return index


TOOLS = get_tool_index()
