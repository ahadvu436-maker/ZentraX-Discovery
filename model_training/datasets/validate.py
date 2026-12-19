"""Validate JSONL fine-tuning datasets without training or uploading data."""
import json
from pathlib import Path

def validate_jsonl(path: str, required_fields=("prompt", "completion"), max_line_chars: int = 100000) -> int:
    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(file_path)
    if not required_fields or any(not isinstance(field, str) or not field for field in required_fields):
        raise ValueError("required_fields must contain non-empty field names")
    if not 1 <= max_line_chars <= 1000000:
        raise ValueError("max_line_chars must be 1..1000000")
    count = 0
    with file_path.open(encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                raise ValueError(f"blank JSONL record at line {line_no}")
            if len(line) > max_line_chars:
                raise ValueError(f"record exceeds size limit at line {line_no}")
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at line {line_no}") from exc
            if not isinstance(row, dict) or any(
                not isinstance(row.get(field), str) or not row[field].strip()
                for field in required_fields
            ):
                raise ValueError(f"invalid training record at line {line_no}")
            count += 1
    if count == 0:
        raise ValueError("dataset contains no records")
    return count
