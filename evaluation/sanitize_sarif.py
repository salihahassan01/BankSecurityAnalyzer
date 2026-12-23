"""Remove machine-specific home-directory paths from SARIF files before they are committed.

CodeQL records analyzer and query-pack locations (e.g. C:\\Users\\<name>\\.nuget\\...) in its SARIF output. Those
paths say nothing about the results but reveal the local user name, so the runners call this after each analysis.
Results use repository-relative URIs and are unaffected.

    python evaluation/sanitize_sarif.py evaluation/sarif/*.sarif
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

# JSON may write a Windows separator as "\\" (escaped) or "/" (in file:// URIs).
_SEP = r"(?:\\\\|\\|/)"


def home_pattern(home: Path | None = None) -> re.Pattern[str]:
    home = home or Path.home()
    names = [re.escape(p) for p in home.parts[1:]]  # parts[0] is the anchor: "C:\\" on Windows, "/" elsewhere
    body = (re.escape(home.drive) if home.drive else "") + _SEP + _SEP.join(names)
    return re.compile(r"(?:file:/{2,3})?" + body, re.IGNORECASE)


def sanitize(path: Path, pattern: re.Pattern[str] | None = None) -> int:
    text = path.read_text(encoding="utf-8")
    cleaned, count = (pattern or home_pattern()).subn("~", text)
    if count:
        path.write_text(cleaned, encoding="utf-8", newline="\n")
    return count


def main(argv: list[str]) -> None:
    pattern = home_pattern()
    for name in argv:
        count = sanitize(Path(name), pattern)
        if count:
            print(f"{name}: replaced {count} home-directory path(s)")


if __name__ == "__main__":
    main(sys.argv[1:])
