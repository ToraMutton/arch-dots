"""Agent Health's own configuration file."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .fsread import Limits

PRODUCTS = ("shared", "claude", "codex", "gemini", "zed")


@dataclass
class Config:
    allowed_link_roots: list[Path] = field(default_factory=list)
    disabled_products: list[str] = field(default_factory=list)
    stale_after_days: int = 30
    limits: Limits = field(default_factory=Limits)


def load_config(raw: dict, home: Path) -> tuple[Config, list[str]]:
    """Validate parsed TOML. Every rejected value is returned as a problem."""
    config, problems = Config(), []
    known = {"scan": {"allowed_link_roots", "disabled_products"}, "indicators": {"stale_after_days"},
             "limits": set(Limits.__dataclass_fields__)}
    for section, values in raw.items():
        if section not in known or not isinstance(values, dict):
            problems.append(f"unknown section {section}")
            continue
        problems += [f"unknown key {section}.{key}" for key in values if key not in known[section]]

    def section(name: str) -> dict:
        value = raw.get(name)
        return value if isinstance(value, dict) else {}

    def strings(name: str) -> list[str]:
        value = section("scan").get(name, [])
        if isinstance(value, list) and all(isinstance(entry, str) for entry in value):
            return value
        problems.append(f"scan.{name} must be a list of strings")
        return []

    real_home = Path(os.path.realpath(home))
    for entry in strings("allowed_link_roots"):
        path = home / entry[2:] if entry.startswith("~/") else Path(entry)
        real = Path(os.path.realpath(path))
        if not path.is_absolute() or real == real_home or real in real_home.parents:
            # Allowing the whole home directory would defeat the scope restriction.
            problems.append("scan.allowed_link_roots entries must be absolute and below the home directory's level")
        else:
            config.allowed_link_roots.append(real)
    for entry in strings("disabled_products"):
        if entry in PRODUCTS:
            config.disabled_products.append(entry)
        else:
            problems.append("scan.disabled_products contains an unknown product")

    def positive(values: dict, name: str, where: str, default: int) -> int:
        value = values.get(name, default)
        if type(value) is int and 0 < value <= 1 << 40:
            return value
        problems.append(f"{where}.{name} must be a positive integer")
        return default

    config.stale_after_days = positive(section("indicators"), "stale_after_days", "indicators", 30)
    for name in known["limits"]:
        setattr(config.limits, name, positive(section("limits"), name, "limits", getattr(config.limits, name)))
    return config, problems
