from smime_pqcheck.models import MessageReport, RecipientPath

def test_recipient_path_initialization():
    # Test basic initialization
    rp1 = RecipientPath(index=1, cms_type="KeyTransRecipientInfo", kind="classical")
    assert rp1.index == 1
    assert rp1.cms_type == "KeyTransRecipientInfo"
    assert rp1.kind == "classical"
    assert rp1.algorithm_oid is None
    assert rp1.algorithm_name is None
    assert rp1.recipient_id is None
    assert rp1.details == {}

    # Test full initialization
    details = {"kek_length": 32}
    rp2 = RecipientPath(
        index=2,
        cms_type="KEMRecipientInfo",
        kind="pqc",
        algorithm_oid="2.16.840.1.101.3.4.4.1",
        algorithm_name="ml-kem-512",
        recipient_id="test_id",
        details=details
    )
    assert rp2.index == 2
    assert rp2.cms_type == "KEMRecipientInfo"
    assert rp2.kind == "pqc"
    assert rp2.algorithm_oid == "2.16.840.1.101.3.4.4.1"
    assert rp2.algorithm_name == "ml-kem-512"
    assert rp2.recipient_id == "test_id"
    assert rp2.details == details

def test_message_report_initialization():
    rp = RecipientPath(index=1, cms_type="KEMRecipientInfo", kind="pqc")
    
    import os
    test_file = os.path.join(os.path.dirname(__file__), "data", "sample_message.p7m")
    
    report = MessageReport(
        input_file=test_file,
        content_type="enveloped_data",
        classification="pqc_protected",
        recipients=[rp]
    )
    
    assert report.input_file == test_file
    assert report.content_type == "enveloped_data"
    assert report.classification == "pqc_protected"
    assert len(report.recipients) == 1
    assert report.recipients[0] == rp
    assert report.reasons == []
    assert report.content_encryption_oid is None
    assert report.content_encryption_name is None

def test_message_report_to_dict():
    details = {"kek_length": 32}
    rp = RecipientPath(
        index=1,
        cms_type="KEMRecipientInfo",
        kind="pqc",
        algorithm_oid="2.16.840.1.101.3.4.4.1",
        algorithm_name="ml-kem-512",
        recipient_id="test_id",
        details=details
    )
    
    reasons = ["Every visible recipient path is PQC-approved under the active policy."]
    
    import os
    test_file = os.path.join(os.path.dirname(__file__), "data", "sample_message.p7m")
    
    report = MessageReport(
        input_file=test_file,
        content_type="enveloped_data",
        classification="pqc_protected",
        recipients=[rp],
        reasons=reasons,
        content_encryption_oid="2.16.840.1.101.3.4.1.42",
        content_encryption_name="aes256-cbc"
    )
    
    report_dict = report.to_dict()
    
    assert report_dict["input_file"] == test_file
    assert report_dict["content_type"] == "enveloped_data"
    assert report_dict["classification"] == "pqc_protected"
    
    assert report_dict["content_encryption"]["oid"] == "2.16.840.1.101.3.4.1.42"
    assert report_dict["content_encryption"]["name"] == "aes256-cbc"
    
    assert len(report_dict["recipients"]) == 1
    rp_dict = report_dict["recipients"][0]
    assert rp_dict["index"] == 1
    assert rp_dict["cms_type"] == "KEMRecipientInfo"
    assert rp_dict["kind"] == "pqc"
    assert rp_dict["algorithm_oid"] == "2.16.840.1.101.3.4.4.1"
    assert rp_dict["algorithm_name"] == "ml-kem-512"
    assert rp_dict["recipient_id"] == "test_id"
    assert rp_dict["details"] == details
    
    assert report_dict["reasons"] == reasons

def test_message_classification_output():
    import os
    from smime_pqcheck.cms_lint import lint_cms
    
    test_file = os.path.join(os.path.dirname(__file__), "data", "sample_message.p7m")
    
    # Lint the generated sample file
    report = lint_cms(test_file)
    
    # Output the classification as requested
    print(f"\nClassification for {os.path.basename(test_file)}: {report.classification}")
    
    # The generated file contains both classical (RSA) and PQC (ML-KEM) recipients
    assert report.classification == "unsafe_mixed_mode"
