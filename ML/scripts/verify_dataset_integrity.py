
from pathlib import Path
import hashlib

DATA_DIR = Path("data/raw")

FILES = {
    "NF-ToN-IoT-v2.csv": "c0e014512c9a825146c52982d3cf12d3fce1ccc9",
    "NetFlow_v2_Features.csv": "6cf84d2d76c29321175d9429996d7cda2f3b15d6",
}

def calculate_sha1(file_path: Path) -> str:
    sha1 = hashlib.sha1()

    with file_path.open("rb") as file:
        while chunk := file.read(8 * 1024 * 1024):
            sha1.update(chunk)

    return sha1.hexdigest()

for filename, expected_hash in FILES.items():
    file_path = DATA_DIR / filename

    if not file_path.exists():
        print(f"[MISSING] {filename}")
        continue

    actual_hash = calculate_sha1(file_path)
    status = "PASS" if actual_hash == expected_hash else "FAIL"

    print(f"\nFile: {filename}")
    print(f"Expected: {expected_hash}")
    print(f"Actual:   {actual_hash}")
    print(f"Status:   {status}")
