from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from asn1crypto import pem, x509 as asn1x509
from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.x509.oid import ExtensionOID, ExtendedKeyUsageOID

from .oids import EMAIL_PROTECTION_EKU, ML_KEM, name_for_oid


def _read_cert_bytes(path: str | Path) -> tuple[bytes, bytes]:
    data = Path(path).read_bytes()
    if pem.detect(data):
        _type_name, _headers, der = pem.unarmor(data)
        return data, der
    return data, data


def lint_certificate(path: str | Path) -> Dict[str, Any]:
    original, der = _read_cert_bytes(path)
    cert_asn1 = asn1x509.Certificate.load(der)
    tbs = cert_asn1["tbs_certificate"]
    spki = tbs["subject_public_key_info"]
    alg = spki["algorithm"]["algorithm"].dotted
    public_key_bytes = spki["public_key"].native or b""
    if isinstance(public_key_bytes, str):
        # asn1crypto returns strings for some BIT STRING values; use contents as fallback.
        public_key_bytes = spki["public_key"].contents

    report: Dict[str, Any] = {
        "file": str(path),
        "spki_algorithm_oid": alg,
        "spki_algorithm_name": name_for_oid(alg),
        "public_key_length": len(public_key_bytes),
        "is_ml_kem": alg in ML_KEM,
        "checks": [],
        "warnings": [],
        "classification": "unknown",
    }

    if alg in ML_KEM:
        expected = ML_KEM[alg]["public_key_len"]
        if len(public_key_bytes) == expected:
            report["checks"].append(f"ML-KEM public key length is {expected} octets.")
        else:
            report["warnings"].append(f"Expected ML-KEM public key length {expected}, got {len(public_key_bytes)}.")

        params = spki["algorithm"]["parameters"]
        if params.native is None:
            report["checks"].append("AlgorithmIdentifier parameters are absent.")
        else:
            report["warnings"].append("AlgorithmIdentifier parameters are present; RFC 9935 expects absent parameters.")

    # Use cryptography for extension decoding. Unknown PQ public keys may still allow cert extension parsing.
    cert = x509.load_der_x509_certificate(der, default_backend())
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        usages: List[str] = []
        if ku.digital_signature:
            usages.append("digitalSignature")
        if ku.key_encipherment:
            usages.append("keyEncipherment")
        if ku.key_agreement:
            usages.append("keyAgreement")
        report["key_usage"] = usages
        if alg in ML_KEM and usages == ["keyEncipherment"]:
            report["checks"].append("keyUsage is keyEncipherment only.")
        elif alg in ML_KEM:
            report["warnings"].append("For ML-KEM, keyUsage should be keyEncipherment only when present.")
    except x509.ExtensionNotFound:
        report["key_usage"] = None

    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        eku_oids = [oid.dotted_string for oid in eku]
        report["extended_key_usage"] = eku_oids
        if ExtendedKeyUsageOID.EMAIL_PROTECTION.dotted_string in eku_oids or EMAIL_PROTECTION_EKU in eku_oids:
            report["checks"].append("extendedKeyUsage includes emailProtection.")
        else:
            report["warnings"].append("extendedKeyUsage does not include emailProtection.")
    except x509.ExtensionNotFound:
        report["extended_key_usage"] = None
        report["warnings"].append("No extendedKeyUsage extension found; policy may require emailProtection.")

    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        emails = san.get_values_for_type(x509.RFC822Name)
        report["rfc822_names"] = emails
        if emails:
            report["checks"].append("subjectAltName contains rfc822Name mailbox identity.")
        else:
            report["warnings"].append("subjectAltName has no rfc822Name mailbox identity.")
    except x509.ExtensionNotFound:
        report["rfc822_names"] = []
        report["warnings"].append("No subjectAltName extension found.")

    if alg in ML_KEM and not report["warnings"]:
        report["classification"] = "valid_mlkem_smime_encryption_certificate"
    elif alg in ML_KEM:
        report["classification"] = "mlkem_certificate_with_warnings"
    else:
        report["classification"] = "non_mlkem_or_unknown_certificate"
    return report


def lint_certificate_json(path: str | Path) -> str:
    return json.dumps(lint_certificate(path), indent=2)
