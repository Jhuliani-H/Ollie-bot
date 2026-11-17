"""Versioned, bounded capture contract shared with the Chrome extension."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


class Rect(StrictModel):
    x: float
    y: float
    width: float = Field(gt=0, le=32768)
    height: float = Field(gt=0, le=32768)


class TextRegion(StrictModel):
    text: str = Field(max_length=10000)
    visibility: Literal["visible", "hidden", "uncertain"]
    reason: Literal["normal", "style", "clipped", "occluded", "offscreen", "unknown"]


class ImageRegion(StrictModel):
    rect: Rect
    loaded: bool
    alt: str = Field(default="", max_length=2000)


class LinkRegion(StrictModel):
    text: str = Field(max_length=2000)
    href: str = Field(max_length=8192)


class VisualSnapshot(StrictModel):
    version: Literal[1] = 1
    capture_id: str = Field(min_length=1, max_length=100)
    # Caller binds the exact raw bytes to this capture. Not proof of Gmail identity.
    raw_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    source_message_id: str = Field(min_length=1, max_length=300)
    body_rect: Rect
    viewport_width: int = Field(gt=0, le=32768)
    viewport_height: int = Field(gt=0, le=32768)
    complete: bool
    truncated: bool = False
    regions: list[TextRegion] = Field(max_length=2000)
    links: list[LinkRegion] = Field(default_factory=list, max_length=1000)
    images: list[ImageRegion] = Field(default_factory=list, max_length=100)
