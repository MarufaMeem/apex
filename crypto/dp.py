"""
ACSO-A2A  |  Differential Privacy Simulation Module
Adds calibrated Laplace noise to numeric fields and generalises
categorical fields.  This is a research simulation — not a production
DP library.
"""

import random
import math
from typing import Any


# ------------------------------------------------------------------ #
#  Laplace Noise Engine                                                #
# ------------------------------------------------------------------ #

class LaplaceNoise:
    """
    Simulates Laplace mechanism for (ε, δ)-differential privacy.
    sensitivity / epsilon → noise scale b = sensitivity / epsilon
    """

    def __init__(self, epsilon: float = 1.0, sensitivity: float = 1.0):
        if epsilon <= 0:
            raise ValueError("epsilon must be > 0")
        self.epsilon = epsilon
        self.sensitivity = sensitivity
        self.b = sensitivity / epsilon   # noise scale

    def add(self, value: float) -> float:
        noise = self._laplace_sample(self.b)
        return round(value + noise, 4)

    def _laplace_sample(self, b: float) -> float:
        u = random.uniform(-0.5, 0.5)
        return -b * math.copysign(1, u) * math.log(1 - 2 * abs(u))


# ------------------------------------------------------------------ #
#  Field-Level Privacy Policies                                        #
# ------------------------------------------------------------------ #

FIELD_POLICIES = {
    # field_name → ("action", params)
    "age":              ("laplace", {"epsilon": 0.5, "sensitivity": 10}),
    "income":           ("laplace", {"epsilon": 1.0, "sensitivity": 5000}),
    "blood_pressure":   ("laplace", {"epsilon": 0.8, "sensitivity": 5}),
    "diagnosis_code":   ("generalise", {"mapping": {
                            "cancer": "oncological",
                            "diabetes": "metabolic",
                            "hypertension": "cardiovascular",
                        }}),
    "name":             ("suppress", {}),
    "ssn":              ("suppress", {}),
    "identity":         ("suppress", {}),
    "disease":          ("generalise", {"mapping": {
                            "cancer": "chronic_condition",
                            "hiv": "chronic_condition",
                            "diabetes": "chronic_condition",
                        }}),
}


# ------------------------------------------------------------------ #
#  DP Sanitizer                                                        #
# ------------------------------------------------------------------ #

class DifferentialPrivacySanitizer:

    def __init__(self, global_epsilon: float = 1.0):
        self.global_epsilon = global_epsilon

    def sanitize(self, data: dict) -> dict:
        """Return a DP-sanitized copy of `data`."""
        sanitized = {}
        log_lines = []

        for key, value in data.items():
            policy = FIELD_POLICIES.get(key)

            if policy is None:
                sanitized[key] = value
                continue

            action, params = policy

            if action == "suppress":
                log_lines.append(f"  [DP] '{key}' → SUPPRESSED")
                continue

            elif action == "laplace":
                if not isinstance(value, (int, float)):
                    sanitized[key] = value
                    continue
                eps = params.get("epsilon", self.global_epsilon)
                sens = params.get("sensitivity", 1.0)
                noisy = LaplaceNoise(epsilon=eps, sensitivity=sens).add(float(value))
                sanitized[key] = noisy
                log_lines.append(f"  [DP] '{key}' {value} → {noisy}  (ε={eps})")

            elif action == "generalise":
                mapping = params.get("mapping", {})
                generalised = mapping.get(str(value).lower(), f"generalised_{key}")
                sanitized[key] = generalised
                log_lines.append(f"  [DP] '{key}' '{value}' → '{generalised}'")

        print("[DP ENGINE] Sanitizing fields:")
        for line in log_lines:
            print(line)

        return sanitized

    def compute_privacy_budget(self, fields_touched: int) -> dict:
        return {
            "global_epsilon": self.global_epsilon,
            "fields_sanitized": fields_touched,
            "estimated_privacy_loss": round(self.global_epsilon * fields_touched, 4),
        }
