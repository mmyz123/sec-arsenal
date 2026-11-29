"""Shared TypedDicts for VulnShot data shapes (S8, plan §2.1 models/)."""
from __future__ import annotations

from typing import Any, TypedDict


class ProbeLine(TypedDict, total=False):
    n: int
    y: list[int]
    x: list[int]
    text: str
    role: str


class ProbeResult(TypedDict, total=False):
    width: int
    height: int
    source_hash: str
    source_size: list[int]
    bg: str
    fg: str
    lines: list[ProbeLine]
    heuristic_suspect: bool
    heuristic_hint: str
    ocr_engine: str


class StepResult(TypedDict, total=False):
    name: str
    ok: bool
    error: str
    data: dict[str, Any]
    lines: int
    output: str


class Manifest(TypedDict, total=False):
    source_hash: str
    source_size: list[int]
    image_compressed: str
    image_original_size: int
    image_compressed_size: int
    step: str
