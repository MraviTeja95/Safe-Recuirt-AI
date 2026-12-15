"""Bounded screenshot OCR; the web app does not persist uploaded images."""
import base64
import io
import re

from PIL import Image, ImageDraw, ImageOps, UnidentifiedImageError
import pytesseract

_MAX_PIXELS = 9_000_000


def read_screenshot(stream, keywords):
    try:
        with Image.open(stream, formats=("PNG", "JPEG", "WEBP")) as source:
            if source.width * source.height > _MAX_PIXELS:
                raise ValueError("Screenshot is too large. Crop it to the job description.")
            image = ImageOps.exif_transpose(source).convert("RGB")
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError) as exc:
        raise ValueError("Could not read the image. Use a JPG, PNG, or WebP screenshot.") from exc

    image.thumbnail((2000, 2000))
    try:
        data = pytesseract.image_to_data(image, lang="eng", output_type=pytesseract.Output.DICT, timeout=8)
    except (pytesseract.TesseractError, pytesseract.TesseractNotFoundError, RuntimeError) as exc:
        raise ValueError("Could not read this screenshot. Please paste the job text instead.") from exc

    clean = lambda s: re.sub(r"[^a-z0-9]", "", s.lower())
    matches = {clean(word) for word in keywords}
    draw = ImageDraw.Draw(image)
    words = [(i, word.strip()) for i, word in enumerate(data["text"]) if word.strip()]
    for j, (i, word) in enumerate(words):
        phrase = clean(word) + (clean(words[j + 1][1]) if j + 1 < len(words) else "")
        if clean(word) in matches or phrase in matches:
            x, y = data["left"][i], data["top"][i]
            draw.rectangle((x, y, x + data["width"][i], y + data["height"][i]), outline="#dc2626", width=3)
    image.thumbnail((1000, 1000))
    output = io.BytesIO()
    image.save(output, format="JPEG", quality=75)
    preview = "data:image/jpeg;base64," + base64.b64encode(output.getvalue()).decode("ascii")
    return (" ".join(word for _, word in words)[:20000], preview)
