"""Attachments on the private db volume, never under a path nginx serves."""
import os

from django.conf import settings

MAX_BYTES = 32 * 1024 * 1024  # nginx-portal.conf.j2 has the same limit

# Shown in the page. Anything else is only ever downloaded.
_IMAGES = [(b"\xff\xd8\xff", "image/jpeg"), (b"\x89PNG\r\n\x1a\n", "image/png"),
           (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif")]


def image_type(head):
    """From the file's first bytes, never the name or type the browser claims."""
    for magic, kind in _IMAGES:
        if head.startswith(magic):
            return kind
    return "image/webp" if head[:4] == b"RIFF" and head[8:12] == b"WEBP" else ""


def path(attachment):
    return os.path.join(settings.WORK_FILES_DIR, str(attachment.key))


def save(attachment, upload):
    os.makedirs(settings.WORK_FILES_DIR, mode=0o700, exist_ok=True)
    with open(path(attachment), "wb") as f:
        for chunk in upload.chunks():
            f.write(chunk)


def delete(attachment):
    try:
        os.remove(path(attachment))
    except FileNotFoundError:
        pass
