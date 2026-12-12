"""Small SQL readers shared by the tests: enough parsing to keep the SQL and the Python in step."""

import re

from cyberhouse import config
from cyberhouse.pipeline import PIPELINE_DIR


def pipeline_sql(prefix: str) -> str:
    (path,) = PIPELINE_DIR.glob(f"{prefix}-*.sql")
    return path.read_text(encoding="utf-8")


def declared_columns(text: str) -> list[str]:
    """Column names of a CREATE TABLE (...) with one column per line."""
    return re.findall(r"^  `(\w+)` ", text, flags=re.MULTILINE)


def source_columns(filename: str) -> list[str]:
    return declared_columns((config.SQL_DIR / filename).read_text(encoding="utf-8"))


def split_top_level(text: str) -> list[str]:
    """Split on commas that are not inside parentheses or quotes."""
    parts, depth, quoted, current = [], 0, False, ""
    for char in text:
        if char == "'":
            quoted = not quoted
        if not quoted:
            depth += char == "("
            depth -= char == ")"
        if char == "," and depth == 0 and not quoted:
            parts.append(current)
            current = ""
        else:
            current += char
    parts.append(current)
    return [part.strip() for part in parts]


def output_name(expression: str) -> str:
    if re.search(r"\bAS\s+`?\w+`?$", expression):
        return re.split(r"\bAS\s+", expression)[-1].strip("` \n")
    return expression.split(".")[-1].strip("` \n")


def selected(text: str) -> list[str]:
    """Output column names of the final SELECT of a CREATE TABLE AS."""
    final = text[text.rindex("\nSELECT") + len("\nSELECT") : text.rindex("\nFROM")]
    return [output_name(part) for part in split_top_level(final)]
