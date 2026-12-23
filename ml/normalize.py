import base64
import codecs
import re

LEET_MAP = str.maketrans("013457@$", "oleastas")


def _decode_base64(text: str) -> str:
    out = text
    for token in re.findall(r"[A-Za-z0-9+/=]{20,}", text):
        try:
            padded = token + "=" * (-len(token) % 4)
            decoded = base64.b64decode(padded, validate=True)
            if all(32 <= b < 127 or b in (9, 10, 13) for b in decoded):
                s = decoded.decode("utf-8", errors="ignore")
                if len(s) >= 8:
                    out = out.replace(token, s)
        except Exception:
            pass
    return out


def _decode_rot13(text: str) -> str:
    if not re.search(r"(?i)\brot13\b", text):
        return text
    parts = re.split(r"(?i)rot13[:\s]*", text, maxsplit=1)
    if len(parts) == 2:
        return parts[0] + codecs.decode(parts[1], "rot_13")
    return text


def _normalize_leet(text: str) -> str:
    if not re.search(r"[a-zA-Z]", text):
        return text
    if sum(1 for c in text if c in "013457") < 2 or not re.search(r"[a-zA-Z]", text):
        return text
    return text.translate(LEET_MAP)


def views(text: str):
    out = [text]
    seen = {text}
    for fn in (_decode_base64, _decode_rot13, _normalize_leet):
        for base in list(out):
            new = fn(base)
            if new != base and new not in seen:
                seen.add(new)
                out.append(new)
    return out

