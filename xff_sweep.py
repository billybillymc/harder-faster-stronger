import re
import sys
from pathlib import Path

root = Path(sys.argv[1])
pattern = re.compile(
    r'(\w+)\.headers\.get\(\s*["\']x-forwarded-for["\']\s*,\s*["\']{2}\s*\)\.split\(\s*["\'],["\']\s*\)\[0\]\.strip\(\)',
    re.IGNORECASE,
)
changed = []
for py in root.rglob("*.py"):
    rel = py.relative_to(root).as_posix()
    if rel == "services/security.py" or "__pycache__" in rel or rel.startswith("venv"):
        continue
    text = py.read_text(encoding="utf-8")
    new_text, n = pattern.subn(lambda m: f"client_ip({m.group(1)})", text)
    if not n:
        continue
    if "from services.security import client_ip" not in new_text:
        lines = new_text.splitlines(keepends=True)
        # Find the line index just past the last COMPLETE top-level import
        # statement near the top (multi-line parenthesized imports included).
        insert_at = 0
        i = 0
        limit = min(len(lines), 120)
        while i < limit:
            line = lines[i]
            if re.match(r"^(from |import )", line):
                depth = line.count("(") - line.count(")")
                while depth > 0 and i + 1 < len(lines):
                    i += 1
                    depth += lines[i].count("(") - lines[i].count(")")
                insert_at = i + 1
            i += 1
        lines.insert(insert_at, "from services.security import client_ip\n")
        new_text = "".join(lines)
    py.write_text(new_text, encoding="utf-8")
    changed.append((rel, n))

for rel, n in sorted(changed):
    print(f"{rel}: {n}")
print(f"\n{len(changed)} files, {sum(n for _, n in changed)} replacements")
