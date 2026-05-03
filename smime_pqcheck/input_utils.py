from __future__ import annotations

import base64
from email import policy
from email.parser import BytesParser
from pathlib import Path

from asn1crypto import pem


def load_der_from_file(path: str | Path) -> bytes:
    data = Path(path).read_bytes()
    if pem.detect(data):
        _type_name, _headers, der = pem.unarmor(data)
        return der
    # Very small S/MIME .eml extractor: return the first application/pkcs7-mime or pkcs7-signature part.
    if b"Content-Type:" in data[:4096] or b"content-type:" in data[:4096].lower():
        msg = BytesParser(policy=policy.default).parsebytes(data)
        for part in msg.walk():
            ctype = part.get_content_type().lower()
            if ctype in {"application/pkcs7-mime", "application/x-pkcs7-mime", "application/pkcs7-signature"}:
                payload = part.get_payload(decode=True)
                if payload:
                    return payload
        # Some clients store a base64 body without a multipart wrapper.
        payload = msg.get_payload(decode=True)
        if payload:
            return payload
    # Try base64 fallback for .p7m text files.
    compact = b"".join(data.split())
    try:
        if compact and all(c in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=" for c in compact[:80]):
            return base64.b64decode(compact, validate=True)
    except Exception:
        pass
    return data
