"""Load ML/configs/paths.yaml and resolve every path relative to the ML folder."""
from pathlib import Path

import yaml

ML_ROOT = Path(__file__).resolve().parents[2]  # .../ML


def load_paths(config_file: str = "configs/paths.yaml") -> dict[str, Path]:
    """Return {name: absolute Path}. Relative entries are resolved from ML_ROOT."""
    cfg_path = ML_ROOT / config_file
    with open(cfg_path, encoding="utf-8-sig") as f:
        raw = yaml.safe_load(f) or {}
    paths: dict[str, Path] = {}
    for key, value in (raw.get("paths") or {}).items():
        p = Path(value)
        paths[key] = p if p.is_absolute() else (ML_ROOT / p).resolve()
    return paths


if __name__ == "__main__":
    for name, path in load_paths().items():
        print(f"{name:15s} {'OK ' if path.exists() else 'MISSING'} {path}")