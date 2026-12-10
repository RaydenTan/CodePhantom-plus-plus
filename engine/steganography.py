import base64
import io
import wave

from PIL import Image, PngImagePlugin


def _data_uri(data, mime):
    return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


def _payload(message):
    data = message.encode("utf-8")
    return len(data).to_bytes(4, "big") + data


def _bits(data):
    for byte in data:
        for shift in range(7, -1, -1):
            yield (byte >> shift) & 1


def _hide_image_lsb(image, message):
    image = image.convert("RGB")
    channels = [channel for pixel in image.getdata() for channel in pixel]
    payload = _payload(message)
    required = len(payload) * 8
    if required > len(channels):
        raise ValueError("The message is too large for this image.")

    changed = channels.copy()
    for index, bit in zip(range(required), _bits(payload)):
        changed[index] = (changed[index] & 0xfe) | bit

    pixels = [
        tuple(changed[index:index + 3])
        for index in range(0, len(changed), 3)
    ]
    image.putdata(pixels)
    output = io.BytesIO()
    image.save(output, format="PNG")
    return output.getvalue()


def _extract_image_lsb(image):
    image = image.convert("RGB")
    channels = [channel for pixel in image.getdata() for channel in pixel]
    if len(channels) < 32:
        raise ValueError("This image does not contain a valid hidden message.")

    bits = [channel & 1 for channel in channels]
    header = 0
    for bit in bits[:32]:
        header = (header << 1) | bit
    length = header
    required = 32 + length * 8
    if length <= 0 or required > len(bits):
        raise ValueError("This image does not contain a valid hidden message.")

    data = bytearray()
    for index in range(32, required, 8):
        value = 0
        for bit in bits[index:index + 8]:
            value = (value << 1) | bit
        data.append(value)
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("The hidden data is not valid UTF-8 text.") from error


def _hide_audio_lsb(upload, message):
    upload.stream.seek(0)
    source = wave.open(upload.stream, "rb")
    params = source.getparams()
    frames = source.readframes(params.nframes)
    source.close()

    payload = _payload(message)
    required = len(payload) * 8
    if required > len(frames):
        raise ValueError("The message is too large for this WAV file.")

    changed = bytearray(frames)
    for index, bit in zip(range(required), _bits(payload)):
        changed[index] = (changed[index] & 0xfe) | bit

    output = io.BytesIO()
    target = wave.open(output, "wb")
    target.setparams(params)
    target.writeframes(bytes(changed))
    target.close()
    return output.getvalue()


def _extract_audio_lsb(upload):
    upload.stream.seek(0)
    source = wave.open(upload.stream, "rb")
    frames = source.readframes(source.getnframes())
    source.close()
    if len(frames) < 32:
        raise ValueError("This WAV file does not contain a valid hidden message.")

    bits = [value & 1 for value in frames]
    header = 0
    for bit in bits[:32]:
        header = (header << 1) | bit
    length = header
    required = 32 + length * 8
    if length <= 0 or required > len(bits):
        raise ValueError("This WAV file does not contain a valid hidden message.")

    data = bytearray()
    for index in range(32, required, 8):
        value = 0
        for bit in bits[index:index + 8]:
            value = (value << 1) | bit
        data.append(value)
    try:
        return bytes(data).decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("The hidden data is not valid UTF-8 text.") from error


def encode(mode, upload, message):
    if upload is None or not upload.filename:
        raise ValueError("Choose a carrier file.")

    mode = mode.strip().lower()
    if mode == "image_lsb":
        image = Image.open(upload.stream)
        data = _hide_image_lsb(image, message)
        return _data_uri(data, "image/png")
    if mode == "image_metadata":
        image = Image.open(upload.stream).convert("RGBA")
        info = PngImagePlugin.PngInfo()
        info.add_text("CodePhantom++", message)
        output = io.BytesIO()
        image.save(output, format="PNG", pnginfo=info)
        return _data_uri(output.getvalue(), "image/png")
    if mode == "audio_lsb":
        data = _hide_audio_lsb(upload, message)
        return _data_uri(data, "audio/wav")
    raise ValueError(f"Unsupported steganography format: {mode}")


def decode(mode, upload):
    if upload is None or not upload.filename:
        raise ValueError("Choose a file containing a hidden message.")

    mode = mode.strip().lower()
    if mode == "image_lsb":
        return _extract_image_lsb(Image.open(upload.stream))
    if mode == "image_metadata":
        image = Image.open(upload.stream)
        value = image.info.get("CodePhantom++") or image.info.get("CodePhantom")
        if not value:
            raise ValueError("No CodePhantom++ metadata was found in the PNG.")
        return value
    if mode == "audio_lsb":
        return _extract_audio_lsb(upload)
    raise ValueError(f"Unsupported steganography format: {mode}")
