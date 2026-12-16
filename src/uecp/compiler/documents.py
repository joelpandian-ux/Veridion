"""Turn an uploaded SOP (PDF or text) into plain text."""

from __future__ import annotations

import hashlib
import io


class DocumentError(ValueError):
    pass


MAX_BYTES = 10 * 1024 * 1024


def document_text(data: bytes, filename: str = "") -> str:
    if len(data) > MAX_BYTES:
        raise DocumentError("document is larger than 10 MB")
    if data[:5] == b"%PDF-" or filename.lower().endswith(".pdf"):
        from pypdf import PdfReader
        from pypdf.errors import PdfReadError

        try:
            reader = PdfReader(io.BytesIO(data))
            pages = [page.extract_text() or "" for page in reader.pages]
        except PdfReadError as exc:
            raise DocumentError(f"could not read PDF: {exc}") from exc
        text = "\n\n".join(pages).strip()
        if not text:
            raise DocumentError("the PDF has no extractable text (scanned images need OCR)")
        return text
    try:
        return data.decode("utf-8").strip()
    except UnicodeDecodeError as exc:
        raise DocumentError("document is neither a PDF nor UTF-8 text") from exc


def document_hash(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()
