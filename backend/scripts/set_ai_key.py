"""Securely store GEMINI_API_KEY in D:\\SHADOW\\.env using masked terminal input.

Usage:
    D:\\SHADOW\\.venv\\Scripts\\python.exe D:\\SHADOW\\backend\\scripts\\set_ai_key.py
"""

import getpass
from pathlib import Path
import re

ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"


def _upsert_env_line(lines: list[str], key: str, value: str) -> list[str]:
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    new_line = f'{key}="{value}"\n'
    for idx, line in enumerate(lines):
        if pattern.match(line):
            lines[idx] = new_line
            return lines
    lines.append(new_line)
    return lines


def main() -> int:
    print("=== SHADOW Secure Gemini API Key Setup ===")
    api_key = getpass.getpass("Enter your GEMINI_API_KEY (hidden): ").strip()
    if not api_key:
        print("Aborted: GEMINI_API_KEY cannot be empty.")
        return 1

    lines = ENV_PATH.read_text(encoding="utf-8").splitlines(keepends=True) if ENV_PATH.exists() else []
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"

    lines = _upsert_env_line(lines, "GEMINI_API_KEY", api_key)
    lines = _upsert_env_line(lines, "AI_PROVIDER", "gemini")

    ENV_PATH.write_text("".join(lines), encoding="utf-8")
    print(f"Saved GEMINI_API_KEY and AI_PROVIDER=gemini to {ENV_PATH} (key hidden).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
