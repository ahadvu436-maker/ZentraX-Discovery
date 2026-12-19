import os
from dataclasses import dataclass
@dataclass(frozen=True)
class RuntimeConfig:
    environment: str
    asi_model: str
    request_timeout: float
    @classmethod
    def from_env(cls):
        model = os.getenv("ASI_ONE_MODEL", "asi1")
        if model not in {"asi1", "asi1-mini", "asi1-ultra"}: raise ValueError("unsupported ASI model")
        return cls(os.getenv("APP_ENV", "development"), model, float(os.getenv("ASI_TIMEOUT_SECONDS", "45")))