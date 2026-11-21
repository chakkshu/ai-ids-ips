"""Request validation helpers shared by Phase 7 JSON blueprints."""

from __future__ import annotations

from typing import Any, TypeVar

from flask import request
from pydantic import BaseModel, ValidationError

T = TypeVar("T", bound=BaseModel)


def parse_query(model: type[T]) -> tuple[T | None, tuple[dict[str, Any], int] | None]:
    """Validate Flask query args into a Pydantic model."""

    try:
        return model.model_validate(dict(request.args)), None
    except ValidationError as exc:
        return None, (
            {
                "error": "invalid_query",
                "status": 400,
                "details": exc.errors(include_url=False),
            },
            400,
        )


def parse_json(model: type[T]) -> tuple[T | None, tuple[dict[str, Any], int] | None]:
    """Validate a JSON body into a Pydantic model."""

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return None, ({"error": "invalid_json", "status": 400}, 400)
    try:
        return model.model_validate(payload), None
    except ValidationError as exc:
        return None, (
            {
                "error": "invalid_request",
                "status": 400,
                "details": exc.errors(include_url=False),
            },
            400,
        )
