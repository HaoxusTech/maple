"""Server policy for sending Slack files. Never infer intent from a message."""
import csv
import io
import os
from pathlib import PurePosixPath
import re
import subprocess
import xml.etree.ElementTree as ET
from zipfile import BadZipFile, ZipFile, ZIP_DEFLATED, ZIP_STORED
import zlib


# The 1 MiB action frame includes base64 plus the review envelope. Its
# nested audit record must also fit after two more base64 encodings.
MAX_IMAGE = 512 * 1024


def media_type(data):
    if data.startswith(b"\xff\xd8\xff") and data.endswith(b"\xff\xd9"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n") and data.endswith(b"IEND\xaeB\x60\x82"):
        return "png"
    raise ValueError("Expected JPEG or PNG")


def decoded_image(data):
    """Bound memory before decoding and check the full stream, including PNG CRCs."""
    from PIL import Image
    try:
        kind = media_type(data).upper()
        with Image.open(io.BytesIO(data), formats=[kind]) as probe:
            if probe.width * probe.height > 12_000_000 or getattr(probe, "is_animated", False):
                raise ValueError("Unsupported image dimensions or animation")
            probe.verify()
        image = Image.open(io.BytesIO(data), formats=[kind])
        image.load()
        return image
    except (Image.DecompressionBombError, SyntaxError, OSError, EOFError, OverflowError,
            ValueError, TypeError, IndexError, zlib.error) as exc:
        raise ValueError("Invalid image") from exc


def image_for_delivery(data):
    """Fit a native result in the audited upload, keeping the resolution when possible."""
    with decoded_image(data) as image:
        if len(data) <= MAX_IMAGE:
            return data
        rgb = image.convert("RGB")
        for quality in (92, 82, 70):
            out = io.BytesIO()
            rgb.save(out, "JPEG", quality=quality)
            if out.tell() <= MAX_IMAGE:
                return out.getvalue()
        rgb.thumbnail((1024, 1024))
        out = io.BytesIO()
        rgb.save(out, "JPEG", quality=75)
        if out.tell() <= MAX_IMAGE:
            return out.getvalue()
        raise ValueError("Image too large for delivery")


class FileRejected(ValueError):
    """Nothing was submitted to Slack."""


SUPPORTED = frozenset({"pdf", "png", "jpg", "jpeg", "xlsx", "txt", "csv"})


def allowed_types():
    config = os.getenv("MAPLE_OUTBOUND_FILE_TYPES")
    if config is None:
        return SUPPORTED
    return SUPPORTED.intersection(item.strip().lower().removeprefix(".") for item in config.split(","))


def _pdf(data):
    if not data.startswith(b"%PDF-") or not data.rstrip().endswith(b"%%EOF"):
        return False
    # PDF names may escape bytes. Reject opaque object streams and embedded
    # actions rather than treating a PDF header as proof of a static document.
    names = re.sub(rb"#([A-Fa-f0-9]{2})", lambda m: bytes([int(m[1], 16)]), data)
    if re.search(rb"/(?:JS|JavaScript|OpenAction|AA|Launch|EmbeddedFiles?|RichMedia|XFA|ObjStm|Encrypt|AcroForm|GoToR)\b", names):
        return False
    # Poppler already ships with Maple. Parse from stdin without credentials.
    info = subprocess.run(["/usr/bin/pdfinfo", "-"], input=data, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env={"LC_ALL": "C"}, timeout=3)
    return info.returncode == 0 and bool(re.search(rb"^Pages:\s+[1-9]", info.stdout, re.M))


def _workbook(data):
    if not data.startswith(b"PK\x03\x04"):
        return False
    with ZipFile(io.BytesIO(data)) as book:
        names = set(book.namelist())
        if (len(names) != len(book.filelist) or len(names) > 256
                or sum(i.file_size for i in book.filelist) > 8 << 20
                or not {"[Content_Types].xml", "xl/workbook.xml", "_rels/.rels"} <= names):
            return False
        sheet = False
        for entry in book.filelist:
            name = entry.filename
            if (entry.compress_type not in (ZIP_STORED, ZIP_DEFLATED) or entry.flag_bits & 1
                    or not name.endswith((".xml", ".rels")) or ".." in name or "\\" in name):
                return False
            raw = book.read(entry).decode("utf-8-sig")
            if re.search(r"<!DOCTYPE|<!ENTITY|macroEnabled|vbaProject|externalLink|oleObject|connections\+", raw, re.I):
                return False
            root = ET.fromstring(raw)
            if name == "xl/workbook.xml" and not root.tag.endswith("}workbook"):
                return False
            if name.startswith("xl/worksheets/") and root.tag.endswith("}worksheet"):
                sheet = True
            for node in root.iter():
                if (node.get("TargetMode", "").lower() == "external"
                        or node.tag.split("}")[-1] in {"f", "formula", "definedName", "oleObject", "externalReference"}):
                    return False
        return sheet


def check_file(filename, data):
    """Check the immutable upload. Return image metadata for Slack receipt checks."""
    metadata = None
    suffix = PurePosixPath(filename).suffix.lower().removeprefix(".")
    if (suffix not in allowed_types() or not 0 < len(data) <= MAX_IMAGE
            or not re.fullmatch(r"[\w ()-]+\.[A-Za-z0-9]+", filename)):
        raise FileRejected("Unsupported attachment name, size or type")
    try:
        if suffix == "pdf":
            valid = _pdf(data)
        elif suffix == "xlsx":
            valid = _workbook(data)
        elif suffix in {"jpg", "jpeg", "png"}:
            with decoded_image(data) as image:
                valid = image.format.lower() == ("jpeg" if suffix == "jpg" else suffix)
                metadata = {"mimetype": image.get_format_mimetype(),
                            "original_w": image.width, "original_h": image.height}
        else:
            text = data.decode("utf-8-sig")
            valid = "\0" not in text and not text.startswith(("#!", "MZ"))
            if suffix == "csv":
                valid = valid and all(not field.lstrip().startswith(("=", "+", "-", "@"))
                                      for row in csv.reader(io.StringIO(text), strict=True) for field in row)
    except (ValueError, LookupError, OSError, subprocess.TimeoutExpired, BadZipFile,
            ET.ParseError, RuntimeError, zlib.error, csv.Error, EOFError):
        valid = False
    if not valid:
        raise FileRejected("Unsupported attachment content")
    return metadata
