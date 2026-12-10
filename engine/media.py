import base64
import io
import os
import tempfile

import barcode
from barcode.writer import SVGWriter
from PIL import Image
import qrcode
from qrcode.image.svg import SvgImage
from pystrich.aztec import AztecEncoder
from pystrich.datamatrix import DataMatrixEncoder


SVG_MODES = {"qr"}
BARCODE_MODES = {"code128", "ean13", "upca", "isbn"}


def _data_uri(data, mime):
    return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


def encode(mode, content):
    mode = mode.strip().lower()
    if mode == "qr":
        code = qrcode.make(content, image_factory=SvgImage)
        output = io.BytesIO()
        code.save(output)
        return _data_uri(output.getvalue(), "image/svg+xml")

    if mode in {"datamatrix", "aztec"}:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "code.png")
            encoder = (
                DataMatrixEncoder(content)
                if mode == "datamatrix"
                else AztecEncoder(content)
            )
            encoder.save(path, cellsize=5)
            with open(path, "rb") as source:
                return _data_uri(source.read(), "image/png")

    if mode in BARCODE_MODES:
        kind = {
            "code128": "code128",
            "ean13": "ean13",
            "upca": "upca",
            "isbn": "isbn13",
        }[mode]
        code = barcode.get(kind, content, writer=SVGWriter())
        output = io.BytesIO()
        code.write(output)
        return _data_uri(output.getvalue(), "image/svg+xml")

    raise ValueError(f"Unsupported visual code format: {mode}")


def decode(upload):
    if upload is None or not upload.filename:
        raise ValueError("Choose an image containing a scannable code.")

    image = Image.open(upload.stream).convert("RGB")

    try:
        import zxingcpp
        results = zxingcpp.read_barcodes(image)
        if results:
            return results[0].text
    except ImportError:
        pass

    try:
        import cv2
        import numpy as np

        array = cv2.cvtColor(np.array(image), cv2.COLOR_RGB2BGR)
        data, _, _ = cv2.QRCodeDetector().detectAndDecode(array)
        if data:
            return data

        ok, decoded, _ = cv2.barcode_BarcodeDetector().detectAndDecode(array)
        if ok and decoded:
            return decoded[0]
    except Exception as error:
        raise ValueError("The uploaded image could not be decoded.") from error

    raise ValueError("No scannable code was found in the image.")
