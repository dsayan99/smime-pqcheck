# SMIME-PQCheck

SMIME-PQCheck is a conservative prototype verifier for post-quantum S/MIME migration.
It does **not** decrypt email and it is **not** a full S/MIME client. It inspects X.509
certificates and CMS/S/MIME `EnvelopedData` objects to answer a narrower assurance
question:

> Is this encrypted S/MIME object actually protected by PQC-approved recipient
> key-management paths under a stated policy?

The central rule is message-level and universal: every valid recipient path to the
same content-encryption key (CEK) must satisfy the active policy. A message with one
ML-KEM recipient and one RSA recipient is classified as `unsafe_mixed_mode`, because
the same encrypted content can be recovered through the classical path.

## Features

- Parse X.509 certificates and detect ML-KEM SubjectPublicKeyInfo OIDs.
- Check ML-KEM public key length, absent AlgorithmIdentifier parameters, keyUsage,
  emailProtection EKU, and mailbox SAN evidence.
- Parse CMS `EnvelopedData` using `asn1crypto`.
- Classify recipient paths as `pqc`, `hybrid`, `classical`, `unknown`, or `invalid`.
- Detect unsafe mixed-mode composition.
- Analyze directories of `.eml`, `.p7m`, `.cms`, `.der`, or `.pem` files and compute
  simple recipient-key blast-radius counts where recipient identifiers are visible.

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Dependencies:

- `asn1crypto`
- `cryptography`
- `PyYAML`
- `pytest`

## Usage

Lint an X.509 certificate:

```bash
smime-pqcheck cert bob-mlkem.pem
```

Lint a CMS/S/MIME EnvelopedData object under a strict PQC policy:

```bash
smime-pqcheck cms message.p7m --policy examples/policy-pqc-only.yml
```

Analyze an archive directory:

```bash
smime-pqcheck archive ./mail-archive --policy examples/policy-pqc-only.yml
```

## Output classes

- `pqc_protected`: every visible recipient path is PQC-approved.
- `hybrid_protected`: every visible recipient path is PQC or approved hybrid.
- `classical_only`: all visible paths are classical.
- `unsafe_mixed_mode`: PQC/hybrid paths coexist with at least one classical path.
- `invalid`: malformed CMS or mandatory profile violation.
- `unknown`: missing evidence or unsupported OIDs.

## Policy model

Policies are YAML files. The strict default policy allows only ML-KEM OIDs:

```yaml
policy_name: pqc-only-smime-2026
allowed_kinds: [pqc]
allow_unknown: false
approved_pqc_kems:
  - "2.16.840.1.101.3.4.4.1"  # ML-KEM-512
  - "2.16.840.1.101.3.4.4.2"  # ML-KEM-768
  - "2.16.840.1.101.3.4.4.3"  # ML-KEM-1024
approved_hybrid_kems: []
```

## Limitations

This is a research prototype. It can validate visible CMS and certificate evidence,
but it cannot prove:

- honest key generation;
- absence of kleptographic backdoors;
- side-channel resistance;
- non-compromise of private keys;
- correct CA identity validation;
- full mail-client behavior or plaintext handling.

Unknown algorithms are deliberately not treated as PQC-safe. Add hybrid/composite OIDs
only after your policy explicitly approves the relevant standard.

## Testing and Sample Data

A script to generate sample test data containing both classical RSA and PQC ML-KEM recipient paths is provided in the `tests/` directory.

To generate the sample files (`.p7m`, `.eml`, `.pem`):

```bash
python3 tests/generate_test_data.py
```

To run the test suite and verify the validation framework's classification on the sample file:

```bash
python3 -m pytest tests/test_models.py -s
```
