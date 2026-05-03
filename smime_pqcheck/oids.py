"""OID registry used by the verifier.

The registry is deliberately small and policy-oriented. Unknown OIDs are not
classified as PQC-safe.
"""

ML_KEM = {
    "2.16.840.1.101.3.4.4.1": {"name": "ML-KEM-512", "public_key_len": 800},
    "2.16.840.1.101.3.4.4.2": {"name": "ML-KEM-768", "public_key_len": 1184},
    "2.16.840.1.101.3.4.4.3": {"name": "ML-KEM-1024", "public_key_len": 1568},
}

# RFC 9629: id-ori-kem ::= { id-ori 3 }, id-ori ::= 1.2.840.113549.1.9.16.13
ID_ORI_KEM = "1.2.840.113549.1.9.16.13.3"

CLASSICAL_KEY_TRANSPORT = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.7": "id-RSAES-OAEP",
}

CLASSICAL_KEY_AGREEMENT = {
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "1.3.132.1.12": "dhSinglePass-stdDH-sha256kdf-scheme",
    "1.3.133.16.840.63.0.2": "dhSinglePass-stdDH-sha1kdf-scheme",
    "1.3.133.16.840.63.0.3": "dhSinglePass-cofactorDH-sha1kdf-scheme",
}

CONTENT_ENCRYPTION = {
    "2.16.840.1.101.3.4.1.42": "aes256-CBC",
    "2.16.840.1.101.3.4.1.46": "aes256-GCM",
    "2.16.840.1.101.3.4.1.2": "aes128-CBC",
    "2.16.840.1.101.3.4.1.6": "aes128-GCM",
}

EMAIL_PROTECTION_EKU = "1.3.6.1.5.5.7.3.4"


def name_for_oid(oid: str) -> str:
    if oid in ML_KEM:
        return ML_KEM[oid]["name"]
    if oid in CLASSICAL_KEY_TRANSPORT:
        return CLASSICAL_KEY_TRANSPORT[oid]
    if oid in CLASSICAL_KEY_AGREEMENT:
        return CLASSICAL_KEY_AGREEMENT[oid]
    if oid in CONTENT_ENCRYPTION:
        return CONTENT_ENCRYPTION[oid]
    if oid == ID_ORI_KEM:
        return "id-ori-kem"
    return oid
