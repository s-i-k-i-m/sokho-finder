"""Module enable/disable configuration (``config/modules.json``)."""
from __future__ import annotations

import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_FILE = PROJECT_ROOT / "config" / "modules.json"

# ``native`` is the built-in scanner (no external dependency).
DEFAULT_MODULES = {
    "native": True,
    "sherlock": True,
    "maigret": True,
    "holehe": True,
    "theharvester": True,
    "subfinder": True,
    "phoneinfoga": True,
    "exiftool": True,
}


def _save_config(config: dict) -> None:
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary_file = CONFIG_FILE.with_suffix(".tmp")

    with temporary_file.open("w", encoding="utf-8") as file:
        json.dump(config, file, indent=4)

    temporary_file.replace(CONFIG_FILE)


def _load_config() -> dict:
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)

    if not CONFIG_FILE.exists():
        config = {"modules": DEFAULT_MODULES.copy()}
        _save_config(config)
        return config

    try:
        with CONFIG_FILE.open("r", encoding="utf-8") as file:
            config = json.load(file)
    except (json.JSONDecodeError, OSError) as exc:
        raise RuntimeError(
            f"Cannot read module configuration: {exc}"
        ) from exc

    if not isinstance(config, dict):
        raise RuntimeError("Invalid configuration format.")

    modules = config.get("modules")

    if not isinstance(modules, dict):
        raise RuntimeError("Invalid modules configuration.")

    for name, enabled in DEFAULT_MODULES.items():
        modules.setdefault(name, enabled)

    return config


def get_modules_status() -> dict:
    return _load_config()["modules"].copy()


def set_module_enabled(name: str, enabled: bool) -> None:
    name = name.lower()

    if name not in DEFAULT_MODULES:
        raise ValueError(
            f"Unknown module: {name}. Available modules: "
            f"{', '.join(DEFAULT_MODULES)}"
        )

    config = _load_config()
    config["modules"][name] = enabled
    _save_config(config)


def is_module_enabled(name: str) -> bool:
    return bool(get_modules_status().get(name.lower(), False))
