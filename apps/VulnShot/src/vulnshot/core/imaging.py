"""Image inspection: content hashing and dimension probing."""

from __future__ import annotations

import hashlib

from PIL import Image


def content_hash(s: str, length: int = 16) -> str:
    """SHA-256 hash of a string, truncated to `length` hex chars."""
    return hashlib.sha256(s.encode("utf-8")).hexdigest()[:length]
def compute_image_hash(img_path: str, length: int | None = None) -> str | None:
    """Compute SHA-256 hash of image file content (bytes, not pixels).

    Returns hex string (full 64 chars if length=None, else truncated).
    Returns None if file not readable.
    """
    try:
        h = hashlib.sha256()
        with open(img_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest() if length is None else h.hexdigest()[:length]
    except OSError:
        return None
def get_image_size(img_path: str) -> tuple[int, int] | None:
    """Return (width, height) of image, or None on error."""
    try:
        with Image.open(img_path) as im:
            return im.size
    except (OSError, ValueError):
        return None
