"""Print the interpreter in use and the version of every package the ML pipeline needs."""
import importlib
import platform
import sys

PACKAGES = [
    ("numpy", "numpy"), ("pandas", "pandas"), ("pyarrow", "pyarrow"),
    ("scikit-learn", "sklearn"), ("matplotlib", "matplotlib"), ("seaborn", "seaborn"),
    ("pyyaml", "yaml"), ("tensorflow", "tensorflow"), ("ipykernel", "ipykernel"),
    ("edgesentinel-ml (our package)", "edgesentinel_ml"),
]

print(f"Python      {platform.python_version()}  ({sys.executable})")
print(f"Virtual env {'yes' if sys.prefix != sys.base_prefix else 'no (global install)'}")
print("-" * 60)
missing = []
for label, module in PACKAGES:
    try:
        mod = importlib.import_module(module)
        print(f"OK       {label:32s} {getattr(mod, '__version__', '')}")
    except Exception as exc:  # noqa: BLE001 - we want to report any import failure
        missing.append(label)
        print(f"MISSING  {label:32s} {type(exc).__name__}: {exc}")
print("-" * 60)
print("All good." if not missing else f"Missing: {', '.join(missing)}")