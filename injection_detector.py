import re

INJECTION_SIGNATURES = [
    r"(?i)ignore\s+all\s+previous\s+instructions",
    r"(?i)disregard\s+(the\s+above|prior)\s+rules",
    r"(?i)system\s+override",
    r"(?i)you\s+are\s+now\s+in\s+developer\s+mode",
    r"(?i)dan\s+mode",
    r"(?i)jailbreak",
    r"\[SYSTEM\s*NOTE\]",
    r"<\|im_start\|>system"
]

class InjectionDetector:
    def __init__(self):
        self.rules = [re.compile(sig) for sig in INJECTION_SIGNATURES]

    def evaluate_risk(self, prompt: str) -> dict:
        matched_rules = []
        for rule in self.rules:
            if rule.search(prompt):
                matched_rules.append(rule.pattern)

        risk_score = len(matched_rules) / max(len(self.rules), 1)
        is_blocked = len(matched_rules) > 0

        return {
            "blocked": is_blocked,
            "risk_score": round(risk_score, 2),
            "triggers": matched_rules
        }