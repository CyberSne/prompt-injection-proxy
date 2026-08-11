import re
from typing import Tuple, Dict

PATTERNS = {
    "EMAIL": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "CREDIT_CARD": r"\b(?:\d[ -]*?){13,16}\b",
    "SSN_ID": r"\b\d{3}-\d{2}-\d{4}\b|\b\d{13}\b",
    "GENERIC_API_KEY": r"(?i)(api[_-]?key|secret|token|bearer)[\s=:\"]+[a-zA-Z0-9_\-]{16,}"
}

class PIIRedactor:
    def __init__(self):
        self.patterns = {k: re.compile(v) for k, v in PATTERNS.items()}

    def inspect_and_redact(self, text: str) -> Tuple[str, Dict[str, int]]:
        detections = {}
        sanitized_text = text

        for ptype, regex in self.patterns.items():
            matches = regex.findall(sanitized_text)
            if matches:
                detections[ptype] = len(matches)
                sanitized_text = regex.sub(f"[{ptype}_REDACTED]", sanitized_text)

        return sanitized_text, detections