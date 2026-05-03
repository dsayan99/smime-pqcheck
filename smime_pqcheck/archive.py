from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, Iterable, List

from .cms_lint import lint_cms
from .policy import Policy


def iter_candidate_files(root: str | Path) -> Iterable[Path]:
    root = Path(root)
    for suffix in ("*.eml", "*.p7m", "*.p7c", "*.cms", "*.der", "*.pem"):
        yield from root.rglob(suffix)


def analyze_archive(root: str | Path, policy: Policy) -> Dict:
    counts = Counter()
    reports: List[Dict] = []
    blast_radius = defaultdict(int)
    errors = []
    for path in iter_candidate_files(root):
        try:
            rep = lint_cms(path, policy)
            d = rep.to_dict()
            reports.append(d)
            counts[rep.classification] += 1
            for r in rep.recipients:
                if r.recipient_id:
                    blast_radius[r.recipient_id] += 1
        except Exception as exc:
            errors.append({"file": str(path), "error": str(exc)})
            counts["parse_error"] += 1
    return {
        "root": str(root),
        "summary": dict(counts),
        "recipient_blast_radius": dict(sorted(blast_radius.items(), key=lambda kv: kv[1], reverse=True)),
        "reports": reports,
        "errors": errors,
    }
