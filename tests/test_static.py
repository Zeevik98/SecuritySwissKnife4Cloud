import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_every_python_file_parses():
    files = list((ROOT / "aws").rglob("*.py"))
    assert len(files) >= 9
    for f in files:
        ast.parse(f.read_text(encoding="utf-8"), filename=str(f))
