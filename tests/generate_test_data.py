import os
import datetime
from asn1crypto import cms, core, algos, x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography import x509 as crypto_x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
public_key = private_key.public_key()

subject = issuer = crypto_x509.Name([
    crypto_x509.NameAttribute(NameOID.COMMON_NAME, u"Test Cert"),
])
cert = crypto_x509.CertificateBuilder().subject_name(
    subject
).issuer_name(
    issuer
).public_key(
    public_key
).serial_number(
    crypto_x509.random_serial_number()
).not_valid_before(
    datetime.datetime.now(datetime.timezone.utc)
).not_valid_after(
    datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=10)
).sign(private_key, hashes.SHA256())

cert_der = cert.public_bytes(serialization.Encoding.DER)
cert_pem = cert.public_bytes(serialization.Encoding.PEM)

os.makedirs('tests/data', exist_ok=True)
with open('tests/data/sample_cert.pem', 'wb') as f:
    f.write(cert_pem)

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

ktri = cms.KeyTransRecipientInfo({
    'version': 'v0',
    'rid': cms.RecipientIdentifier(name='issuer_and_serial_number', value={
        'issuer': x509.Name.build({'common_name': 'Test Cert'}),
        'serial_number': 1
    }),
    'key_encryption_algorithm': cms.KeyEncryptionAlgorithm({
        'algorithm': '1.2.840.113549.1.1.1' # rsaEncryption
    }),
    'encrypted_key': b'dummy_encrypted_key'
})

kem_ri = KEMRecipientInfo({
    'version': 'v0',
    'rid': cms.RecipientIdentifier(name='issuer_and_serial_number', value={
        'issuer': x509.Name.build({'common_name': 'Test Cert KEM'}),
        'serial_number': 2
    }),
    'kem': algos.AlgorithmIdentifier({'algorithm': '2.16.840.1.101.3.4.4.1'}), # ML-KEM-512
    'kemct': b'kem_ciphertext',
    'kdf': algos.AlgorithmIdentifier({'algorithm': '2.16.840.1.101.3.4.2.1'}), # sha256
    'kek_length': 32,
    'wrap': algos.AlgorithmIdentifier({'algorithm': '2.16.840.1.101.3.4.1.45'}), # aes256-wrap
    'encrypted_key': b'wrapped_key'
})

ori = cms.OtherRecipientInfo({
    'ori_type': '1.2.840.113549.1.9.16.13.3', # id-ori-kem
    'ori_value': kem_ri
})

recipients = cms.RecipientInfos([
    cms.RecipientInfo(name='ktri', value=ktri),
    cms.RecipientInfo(name='ori', value=ori)
])

eci = cms.EncryptedContentInfo({
    'content_type': 'data',
    'content_encryption_algorithm': algos.EncryptionAlgorithm({
        'algorithm': '2.16.840.1.101.3.4.1.42', # aes256-cbc
        'parameters': core.OctetString(b'1234567890123456')
    }),
    'encrypted_content': b'encrypted_data'
})

ed = cms.EnvelopedData({
    'version': 'v0',
    'recipient_infos': recipients,
    'encrypted_content_info': eci
})

ci = cms.ContentInfo({
    'content_type': 'enveloped_data',
    'content': ed
})

with open('tests/data/sample_message.p7m', 'wb') as f:
    f.write(ci.dump())

import base64
b64_p7m = base64.b64encode(ci.dump()).decode('utf-8')
eml_content = f"""MIME-Version: 1.0
Content-Type: application/pkcs7-mime; name="smime.p7m"; smime-type=enveloped-data
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="smime.p7m"
To: user@example.com
Subject: PQC S/MIME Test Message

{b64_p7m}
"""

with open('tests/data/sample_message.eml', 'w') as f:
    f.write(eml_content)
