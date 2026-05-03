from smime_pqcheck.policy import Policy, classify_overall


def test_classification_rules():
    p = Policy.pqc_only()
    assert classify_overall(["pqc"], p)[0] == "pqc_protected"
    assert classify_overall(["pqc", "classical"], p)[0] == "unsafe_mixed_mode"
    assert classify_overall(["classical"], p)[0] == "classical_only"
    assert classify_overall(["unknown"], p)[0] == "unknown"
    assert classify_overall(["invalid"], p)[0] == "invalid"
