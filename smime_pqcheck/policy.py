from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Set

import yaml


@dataclass
class Policy:
    name: str
    allowed_kinds: Set[str]
    approved_pqc_kems: Set[str]
    approved_hybrid_kems: Set[str]
    allow_unknown: bool = False

    @classmethod
    def from_file(cls, path: str | Path) -> "Policy":
        data = yaml.safe_load(Path(path).read_text())
        return cls(
            name=data.get("policy_name", "unnamed-policy"),
            allowed_kinds=set(data.get("allowed_kinds", ["pqc"])),
            approved_pqc_kems=set(data.get("approved_pqc_kems", [])),
            approved_hybrid_kems=set(data.get("approved_hybrid_kems", [])),
            allow_unknown=bool(data.get("allow_unknown", False)),
        )

    @classmethod
    def pqc_only(cls) -> "Policy":
        return cls(
            name="pqc-only-default",
            allowed_kinds={"pqc"},
            approved_pqc_kems={
                "2.16.840.1.101.3.4.4.1",
                "2.16.840.1.101.3.4.4.2",
                "2.16.840.1.101.3.4.4.3",
            },
            approved_hybrid_kems=set(),
            allow_unknown=False,
        )


def classify_overall(kinds: Iterable[str], policy: Policy) -> tuple[str, List[str]]:
    kinds = list(kinds)
    reasons: List[str] = []
    if not kinds:
        return "invalid", ["No RecipientInfo entries were found."]
    if any(k == "invalid" for k in kinds):
        return "invalid", ["At least one recipient path is malformed or violates a mandatory profile rule."]
    if any(k == "unknown" for k in kinds) and not policy.allow_unknown:
        return "unknown", ["At least one recipient path uses an unknown or unsupported algorithm."]
    if all(k == "pqc" for k in kinds):
        return "pqc_protected", ["Every visible recipient path is PQC-approved under the active policy."]
    if all(k in {"pqc", "hybrid"} for k in kinds):
        return "hybrid_protected", ["Every visible recipient path is PQC or approved hybrid."]
    if all(k == "classical" for k in kinds):
        return "classical_only", ["Every visible recipient path is classical."]
    if any(k in {"pqc", "hybrid"} for k in kinds) and any(k == "classical" for k in kinds):
        return "unsafe_mixed_mode", [
            "The same encrypted content is recoverable through both PQC/hybrid and classical recipient paths."
        ]
    return "unknown", ["The recipient set could not be classified under the active policy."]
