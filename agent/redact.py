"""Единая фильтрация журналов и недоверенного вывода до передачи вызывающему коду."""
import re

MASK = "[скрыто]"
SENSITIVE = re.compile(
    r"password|passwd|passphrase|pwd|token|secret|api[_-]?key|private[_-]?key|"
    r"access[_-]?key|authorization|cookie|session|credential|auth[_-]?key|"
    r"e[_-]?mail|phone|mobile|address|card[_-]?number|пароль|токен", re.I
)
_PRIVATE = re.compile(r"-----BEGIN [\w ]*PRIVATE KEY-----.*?(?:-----END [\w ]*PRIVATE KEY-----|\Z)", re.S)
_HEADER = re.compile(r"(?im)\b(authorization|proxy-authorization|(?:set-)?cookie)\s*[:=]\s*[^\r\n]*")
_FIELD = re.compile(
    r"""(?<![\w.-])(?P<label>[\w.-]{0,128}(?:""" + SENSITIVE.pattern + r""")[\w.-]{0,128}["']?\s*(?:[:=]|\s)\s*)"""
    r"""(?P<value>"[^"\n]*(?:"|$)|'[^'\n]*(?:'|$)|[^\s,;&}]+)""", re.I | re.M
)
_URI = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,31}://)[^/\s@]+@")
_TOKENS = re.compile(r"(?i)\b(?:bearer\s+\S+|sk-[\w-]{8,}|eyJ[\w-]+\.[\w-]+\.[\w-]+|(?<![\w.+-])[\w.+-]+@[\w.-]+\.[a-z]{2,})")
_CONTROL = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x00-\x08\x0b-\x1f\x7f]")


def mask(text: str) -> str:
    text = _CONTROL.sub("", text)
    text = _PRIVATE.sub(MASK, text)
    text = _URI.sub(r"\1" + MASK + "@", text)
    text = re.sub(r"(?i)([?&][\w.-]+=)[^&\s]*", r"\1" + MASK, text)
    text = re.sub(r"(?i)\b(Basic|Bearer)\s+[a-z0-9+/=_.~-]+", r"\1 " + MASK, text)
    text = _HEADER.sub(r"\1: " + MASK, text)
    text = _TOKENS.sub(MASK, text)
    return _FIELD.sub(lambda m: m["label"] + MASK, text)
