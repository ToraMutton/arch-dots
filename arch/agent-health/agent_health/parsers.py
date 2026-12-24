"""Parse JSON, JSONC, TOML and Markdown front matter as inert data."""

from __future__ import annotations

import json
import re
import tomllib


class ParseProblem(Exception):
    """The message carries a position at most, never file contents."""


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseProblem("not valid UTF-8") from None


def strip_jsonc(text: str) -> str:
    """Blank out comments and trailing commas without touching string contents.

    A character-level scanner is used because patterns such as ``//`` and ``,]``
    are legal inside strings (every URL contains one). Newlines are kept so error
    positions stay correct.
    """
    out = list(text)
    index, length = 0, len(text)
    comma = -1  # position of a comma that might turn out to be trailing
    while index < length:
        char = text[index]
        if char == '"':
            comma = -1
            index += 1
            while index < length and text[index] != '"':
                index += 2 if text[index] == "\\" else 1
            index += 1
        elif text.startswith("//", index):
            while index < length and text[index] not in "\r\n":
                out[index] = " "
                index += 1
        elif text.startswith("/*", index):
            end = text.find("*/", index + 2)
            if end < 0:
                raise ParseProblem("unterminated comment")
            for position in range(index, end + 2):
                if out[position] not in "\r\n":
                    out[position] = " "
            index = end + 2
        else:
            if char == ",":
                comma = index
            elif char in "]}":
                if comma >= 0:
                    out[comma] = " "
                comma = -1
            elif not char.isspace():
                comma = -1
            index += 1
    return "".join(out)


def _loads(text: str) -> dict:
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        raise ParseProblem(f"invalid JSON at line {error.lineno}, column {error.colno}") from None
    except (ValueError, RecursionError):
        raise ParseProblem("JSON is too deeply nested or contains an invalid number") from None
    if not isinstance(value, dict):
        raise ParseProblem("top level is not an object")
    return value


def parse_json(data: bytes) -> dict:
    return _loads(_decode(data))


def parse_jsonc(data: bytes) -> dict:
    text = _decode(data)
    return _loads(strip_jsonc(text)) if text.strip() else {}


def parse_toml(data: bytes) -> dict:
    try:
        return tomllib.loads(_decode(data))
    except tomllib.TOMLDecodeError as error:
        # Messages can quote keys, so keep only the position.
        position = re.search(r"at (line \d+, column \d+|end of document)", str(error))
        raise ParseProblem("invalid TOML" + (f" at {position[1]}" if position else "")) from None
    except (ValueError, RecursionError):
        raise ParseProblem("TOML is too deeply nested or contains an invalid value") from None


PARSERS = {"json": parse_json, "jsonc": parse_jsonc, "toml": parse_toml}


def front_matter(text: str) -> dict[str, str]:
    """Return raw text per top-level key.

    This is deliberately not a YAML parser: rules only need to know that a key is
    present and which words it contains.
    """
    lines = text.lstrip("\ufeff").splitlines()
    if not lines or lines[0].strip() != "---":
        return {}
    fields: dict[str, str] = {}
    key = ""
    for line in lines[1:2000]:
        if line.strip() in ("---", "..."):
            return fields
        match = re.match(r"[\"']?([A-Za-z_][\w-]{0,63})[\"']?\s{0,8}:(.*)", line)
        if match:
            key = match[1].lower()
            fields[key] = match[2].strip()
        elif key:
            fields[key] += "\n" + line
    return {}
