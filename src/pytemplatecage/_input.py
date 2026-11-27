"""Strict bounded text input handling."""
from __future__ import annotations

import unicodedata
from typing import Any, Tuple

from .errors import ERROR_CODES, TemplateCageError


def _invalid(detail: str, offset: int = 0) -> TemplateCageError:
    return TemplateCageError(ERROR_CODES["INVALID_INPUT"], detail, offset)


def _byte_length_before_copy(source: Any) -> int:
    if type(source) is bytes:
        return len(source)
    if type(source) is bytearray:
        return len(source)
    if type(source) is memoryview:
        try:
            if source.ndim != 1:
                raise _invalid("memoryview input must be one dimensional")
            if source.itemsize != 1 or source.format not in ("B", "b", "c"):
                raise _invalid("memoryview input must use a byte-compatible format")
            if not source.contiguous:
                raise _invalid("memoryview input must be contiguous")
            return source.nbytes
        except ValueError:
            raise _invalid("memoryview input is released")
    raise _invalid("template input must be str, bytes, bytearray, or memoryview")


def coerce_text(source: Any, max_bytes: int) -> Tuple[str, int]:
    """Return strict validated text and its UTF-8 byte length.

    Bytes-like objects are measured before any copy or decode. The text scan
    rejects unpaired surrogates, NUL bytes, disallowed C0 and C1 controls,
    Unicode format characters, bidirectional controls, U+2028, and U+2029.
    Tab, line feed, and carriage return remain valid template whitespace.
    """

    if type(max_bytes) is not int or max_bytes < 0:
        raise TemplateCageError(ERROR_CODES["INVALID_POLICY"], "max_bytes must be a non-negative integer")

    if type(source) is str:
        if len(source) > max_bytes:
            raise TemplateCageError(ERROR_CODES["MAX_BYTES"], "template input exceeds max_bytes", 0)
        try:
            encoded = source.encode("utf-8")
        except UnicodeEncodeError as error:
            raise _invalid("template input contains an unpaired surrogate", error.start)
        nbytes = len(encoded)
        if nbytes > max_bytes:
            raise TemplateCageError(ERROR_CODES["MAX_BYTES"], "template input exceeds max_bytes", 0)
        data = encoded
    else:
        nbytes = _byte_length_before_copy(source)
        if nbytes > max_bytes:
            raise TemplateCageError(ERROR_CODES["MAX_BYTES"], "template input exceeds max_bytes", 0)
        try:
            data = bytes(source)
        except ValueError:
            raise _invalid("memoryview input is released")
        if len(data) != nbytes:
            raise _invalid("bytes-like input changed while being copied")

    try:
        text = data.decode("utf-8", "strict")
    except UnicodeDecodeError as error:
        raise _invalid("template input is not strict UTF-8", error.start)

    for index, character in enumerate(text):
        codepoint = ord(character)
        if character in ("\n", "\r", "\t"):
            continue
        if codepoint == 0 or codepoint < 0x20 or 0x7F <= codepoint <= 0x9F:
            raise _invalid("template input contains a disallowed control character", index)
        if 0xD800 <= codepoint <= 0xDFFF:
            raise _invalid("template input contains an unpaired surrogate", index)
        if unicodedata.category(character) == "Cf" or codepoint in (0x2028, 0x2029):
            raise _invalid("template input contains a Unicode format or line separator character", index)
    return text, nbytes
