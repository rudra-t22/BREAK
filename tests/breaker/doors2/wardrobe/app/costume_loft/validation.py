from datetime import date

from flask import request

from .errors import LoftError

CONDITIONS = ("pristine", "worn", "needs-repair", "retired")


def body_with(*required) -> dict:
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise LoftError("Expected a JSON object")
    missing = [name for name in required if data.get(name) in (None, "")]
    if missing:
        raise LoftError("Missing fields: " + ", ".join(missing), 422)
    return data


def iso_date(value: str) -> str:
    try:
        return date.fromisoformat(value).isoformat()
    except (TypeError, ValueError):
        raise LoftError("Dates look like 2031-04-30", 422)


def condition(value: str) -> str:
    if value not in CONDITIONS:
        raise LoftError("Unknown condition", 422)
    return value
