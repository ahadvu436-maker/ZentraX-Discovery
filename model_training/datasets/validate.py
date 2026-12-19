import json
from pathlib import Path
def validate_jsonl(path: str, required_fields=("prompt", "completion")) -> int:
    count = 0
    with Path(path).open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            row = json.loads(line)
            if not isinstance(row, dict) or any(not isinstance(row.get(k), str) or not row[k].strip() for k in required_fields):
                raise ValueError(f"invalid training record at line {line_no}")
            count += 1
    return count