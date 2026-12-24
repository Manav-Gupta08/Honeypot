"""What all configuration models share."""

from pathlib import Path
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, ValidationInfo

IDENTIFIER_PATTERN = r"^[a-z0-9][a-z0-9._-]{0,63}$"


def _resolve_path(value: Path, info: ValidationInfo) -> Path:
    value = value.expanduser()
    if value.is_absolute():
        return value
    context = info.context if isinstance(info.context, dict) else {}
    base_dir = context.get("base_dir")
    base = Path(base_dir) if base_dir is not None else Path.cwd()
    return base / value


ResolvedPath = Annotated[Path, AfterValidator(_resolve_path)]


class StrictModel(BaseModel):
    """Base for configuration models: unknown keys are errors and values are immutable."""

    model_config = ConfigDict(extra="forbid", frozen=True)
