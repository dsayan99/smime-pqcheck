from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class RecipientPath:
    index: int
    cms_type: str
    kind: str
    algorithm_oid: Optional[str] = None
    algorithm_name: Optional[str] = None
    recipient_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)


@dataclass
class MessageReport:
    input_file: str
    content_type: str
    classification: str
    recipients: List[RecipientPath]
    reasons: List[str] = field(default_factory=list)
    content_encryption_oid: Optional[str] = None
    content_encryption_name: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "input_file": self.input_file,
            "content_type": self.content_type,
            "classification": self.classification,
            "content_encryption": {
                "oid": self.content_encryption_oid,
                "name": self.content_encryption_name,
            },
            "recipients": [r.__dict__ for r in self.recipients],
            "reasons": self.reasons,
        }
