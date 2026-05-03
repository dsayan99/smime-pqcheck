from __future__ import annotations

from pathlib import Path
from typing import Optional

from asn1crypto import algos, cms, core

from .input_utils import load_der_from_file
from .models import MessageReport, RecipientPath
from .oids import CLASSICAL_KEY_AGREEMENT, CLASSICAL_KEY_TRANSPORT, CONTENT_ENCRYPTION, ID_ORI_KEM, ML_KEM, name_for_oid
from .policy import Policy, classify_overall


class KEMRecipientInfo(core.Sequence):
    _fields = [
        ("version", cms.CMSVersion),
        ("rid", cms.RecipientIdentifier),
        ("kem", algos.AlgorithmIdentifier),
        ("kemct", core.OctetString),
        ("kdf", algos.AlgorithmIdentifier),
        ("kek_length", core.Integer),
        ("ukm", core.OctetString, {"explicit": 0, "optional": True}),
        ("wrap", algos.AlgorithmIdentifier),
        ("encrypted_key", core.OctetString),
    ]


def _rid_to_string(value) -> Optional[str]:
    try:
        return value.native.__repr__()
    except Exception:
        return None


def _classify_kem_oid(oid: str, policy: Policy) -> tuple[str, str]:
    if oid in policy.approved_pqc_kems or oid in ML_KEM:
        return "pqc", name_for_oid(oid)
    if oid in policy.approved_hybrid_kems:
        return "hybrid", name_for_oid(oid)
    return "unknown", name_for_oid(oid)


def _classify_recipient(ri, index: int, policy: Policy) -> RecipientPath:
    name = ri.name
    chosen = ri.chosen
    if name == "ktri":
        alg_oid = chosen["key_encryption_algorithm"]["algorithm"].dotted
        alg_name = name_for_oid(alg_oid)
        kind = "classical" if alg_oid in CLASSICAL_KEY_TRANSPORT or "rsa" in alg_name.lower() else "unknown"
        return RecipientPath(index, "KeyTransRecipientInfo", kind, alg_oid, alg_name, _rid_to_string(chosen["rid"]))

    if name == "kari":
        alg_oid = chosen["key_encryption_algorithm"]["algorithm"].dotted
        alg_name = name_for_oid(alg_oid)
        kind = "classical" if alg_oid in CLASSICAL_KEY_AGREEMENT or "dh" in alg_name.lower() or "ec" in alg_name.lower() else "unknown"
        return RecipientPath(index, "KeyAgreeRecipientInfo", kind, alg_oid, alg_name, None)

    if name == "ori":
        ori_type = chosen["ori_type"].dotted
        if ori_type != ID_ORI_KEM:
            return RecipientPath(index, "OtherRecipientInfo", "unknown", ori_type, name_for_oid(ori_type))
        try:
            kemri = KEMRecipientInfo.load(chosen["ori_value"].dump())
            kem_oid = kemri["kem"]["algorithm"].dotted
            kind, alg_name = _classify_kem_oid(kem_oid, policy)
            details = {
                "ori_type": ori_type,
                "kdf_oid": kemri["kdf"]["algorithm"].dotted,
                "wrap_oid": kemri["wrap"]["algorithm"].dotted,
                "kek_length": int(kemri["kek_length"].native),
                "kem_ciphertext_len": len(kemri["kemct"].native),
            }
            return RecipientPath(index, "KEMRecipientInfo", kind, kem_oid, alg_name, _rid_to_string(kemri["rid"]), details)
        except Exception as exc:
            return RecipientPath(index, "KEMRecipientInfo", "invalid", ori_type, "id-ori-kem", details={"error": str(exc)})

    if name in {"kekri", "pwri"}:
        return RecipientPath(index, name, "unknown", details={"note": "Symmetric or password recipient path not classified as PQC-safe."})

    return RecipientPath(index, name, "unknown")


def lint_cms(path: str | Path, policy: Optional[Policy] = None) -> MessageReport:
    policy = policy or Policy.pqc_only()
    der = load_der_from_file(path)
    content_info = cms.ContentInfo.load(der)
    ctype = content_info["content_type"].native
    recipients = []
    content_enc_oid = None
    content_enc_name = None

    if ctype != "enveloped_data":
        return MessageReport(str(path), ctype, "invalid", [], [f"CMS content type is {ctype}, not enveloped_data."])

    ed = content_info["content"]
    eci = ed["encrypted_content_info"]
    try:
        content_enc_oid = eci["content_encryption_algorithm"]["algorithm"].dotted
        content_enc_name = CONTENT_ENCRYPTION.get(content_enc_oid, name_for_oid(content_enc_oid))
    except Exception:
        pass

    for idx, ri in enumerate(ed["recipient_infos"], start=1):
        recipients.append(_classify_recipient(ri, idx, policy))

    classification, reasons = classify_overall([r.kind for r in recipients], policy)
    return MessageReport(
        input_file=str(path),
        content_type=ctype,
        classification=classification,
        recipients=recipients,
        reasons=reasons,
        content_encryption_oid=content_enc_oid,
        content_encryption_name=content_enc_name,
    )
