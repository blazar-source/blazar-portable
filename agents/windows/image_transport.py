"""BLAZAR Sprint 4I-D: private screenshot -> validated inline MCP image payload.

The Agent never accepts a caller-supplied image path. Only files created by
already authorized /gui/capture or isolated /browser/screenshot may enter
this encoder. Source PNGs remain in Windows private directories.
"""
from __future__ import annotations

import base64
import hashlib
import io
from pathlib import Path
import re

from PIL import Image, ImageOps, UnidentifiedImageError

MAX_SOURCE_BYTES = 15_000_000
MAX_SOURCE_PIXELS = 20_000_000
MAX_INLINE_BYTES = 650_000
MAX_DIMENSION = 1600
VALID_SHA = re.compile(r"^[a-f0-9]{64}$")
GUI_IMAGE_NAME = re.compile(r"^gui-[a-f0-9]{24}\.png$")
BROWSER_IMAGE_NAME = re.compile(r"^s4g-[a-f0-9]{24}-[a-f0-9]{8}\.png$")


class PreviewError(ValueError):
    pass


def inline_png(path: str | Path, *, private_root: str | Path,
               expected_sha256: str, kind: str,
               max_width: int = 1280) -> dict:
    """Validate a fresh, managed PNG and create safe, bounded PNG/JPEG preview."""
    if not isinstance(expected_sha256, str) or not VALID_SHA.fullmatch(expected_sha256):
        raise PreviewError("invalid source SHA256")
    if kind not in {"gui", "browser"}:
        raise PreviewError("unsupported screenshot source")
    if type(max_width) is not int or not 640 <= max_width <= MAX_DIMENSION:
        raise PreviewError("max_width must be between 640 and 1600")

    private_root = Path(private_root)
    source = Path(path)
    matcher = GUI_IMAGE_NAME if kind == "gui" else BROWSER_IMAGE_NAME
    if not source.is_absolute() or not matcher.fullmatch(source.name):
        raise PreviewError("screenshot name not managed")
    if source.is_symlink() or not source.is_file() or source.parent.is_symlink():
        raise PreviewError("unsafe screenshot path")
    if source.parent.resolve(strict=True) != private_root.resolve(strict=True):
        raise PreviewError("screenshot outside private managed directory")

    length = source.stat().st_size
    if length <= 64 or length > MAX_SOURCE_BYTES:
        raise PreviewError("screenshot size exceeds limits")
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != expected_sha256:
        raise PreviewError("source SHA256 mismatch")
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise PreviewError("source is not PNG")

    try:
        with Image.open(io.BytesIO(data)) as loaded:
            if loaded.format != "PNG":
                raise PreviewError("source format mismatch")
            if loaded.width * loaded.height > MAX_SOURCE_PIXELS:
                raise PreviewError("screenshot dimensions exceed limits")
            original_width, original_height = loaded.size
            loaded.load()
            im = ImageOps.exif_transpose(loaded).convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError) as exc:
        raise PreviewError("invalid screenshot pixels") from exc

    # Preserve code/IDE legibility where possible; shrink only as required.
    if im.width > max_width:
        w = max_width
        h = max(1, round(im.height * (w / im.width)))
        im = im.resize((w, h), Image.Resampling.LANCZOS)

    data_out = b""
    fmt = "png"
    width, height = im.size
    # Prefer lossless PNG for editors, then bounded high-quality JPEG for 3D.
    for step in range(4):
        out = io.BytesIO()
        if step == 0:
            im.save(out, format="PNG", optimize=True)
            fmt = "png"
        else:
            im.save(out, format="JPEG", quality=(88, 80, 74)[step - 1],
                    optimize=True, progressive=False)
            fmt = "jpeg"
        data_out = out.getvalue()
        if len(data_out) <= MAX_INLINE_BYTES:
            break
        if step == 2:
            # Large 3D/GPU frame: bounded final rendition.
            im.thumbnail((960, 720), Image.Resampling.LANCZOS)
    if not data_out or len(data_out) > MAX_INLINE_BYTES:
        raise PreviewError("preview exceeds inline size limit")
    if fmt == "png" and data_out[:8] != b"\x89PNG\r\n\x1a\n":
        raise PreviewError("invalid generated PNG")
    if fmt == "jpeg" and not data_out.startswith(b"\xff\xd8\xff"):
        raise PreviewError("invalid generated JPEG")

    return {
        "ok": True, "source": kind, "mime_type": "image/" + fmt,
        "format": fmt, "width": im.width, "height": im.height,
        "source_width": original_width, "source_height": original_height,
        "bytes": len(data_out), "sha256": hashlib.sha256(data_out).hexdigest(),
        "source_sha256": digest,
        "data": base64.b64encode(data_out).decode("ascii"),
    }


def preview_gui(gui_executor, hwnd: int, *, capture_root: str | Path,
                max_width: int = 1280) -> dict:
    """Only frontmost eligible application windows may be captured."""
    saved = gui_executor.capture(hwnd)
    if not saved.get("ok"):
        raise PreviewError("GUI screenshot refused")
    return inline_png(saved["path"], private_root=capture_root,
                      expected_sha256=saved["sha256"],
                      kind="gui", max_width=max_width)


def preview_browser(browser_proxy, *, session_id: str,
                    capture_root: str | Path, max_width: int = 1280) -> dict:
    """Only screenshots from browser sessions created by this Agent."""
    result = browser_proxy.run("screenshot", {"session_id": session_id})
    if not result.get("ok") or not isinstance(result.get("data"), dict):
        raise PreviewError("isolated browser screenshot rejected")
    saved = result["data"]
    return inline_png(saved["path"], private_root=capture_root,
                      expected_sha256=saved["sha256"],
                      kind="browser", max_width=max_width)

