"""Kabul istatistiği: aile öneki, dışarıdakiler ve tablo toplamı."""
from aegis.gate_stats import family_of, markdown_tables, measured, summarize


def test_family_prefix_ignores_identity_and_negative_control():
    assert family_of("F2_tag") == "F2"
    assert family_of("F4_depth") == "F4"
    assert family_of("identity") is None
    assert family_of("negative_control") is None


def test_counts_split_by_example_operator_and_family():
    rows = [
        {"cve_id": "CVE-1", "operator_id": "F2_tag", "decision": "accepted"},
        {"cve_id": "CVE-1", "operator_id": "F2_tag", "decision": "rejected_not_positive"},
        {"cve_id": "CVE-1", "operator_id": "identity", "decision": "accepted"},
        {"cve_id": "CVE-2", "operator_id": "F1_url_encode", "decision": "rejected_not_relevant"},
        {"cve_id": "CVE-2", "operator_id": "negative_control", "decision": "rejected_wrong_failure"},
    ]
    stats = summarize(rows)
    assert measured(stats["by_example"]["CVE-1"]) == 3
    assert stats["by_example"]["CVE-1"]["accepted"] == 2
    assert stats["by_operator"]["F2_tag"]["counts"]["rejected_not_positive"] == 1
    assert stats["by_operator"]["F2_tag"]["examples"] == {"CVE-1"}
    assert stats["by_family"]["F2"]["accepted"] == 1
    assert stats["by_family"]["F1"]["rejected_not_relevant"] == 1
    assert measured(stats["by_family"]["F3"]) == 0
    assert stats["outside_family"]["accepted"] == 1
    assert stats["outside_family"]["rejected_wrong_failure"] == 1
    text = markdown_tables(stats, ["CVE-1", "CVE-2"])
    assert "| Toplam | 5 | 2 | 1 | 1 | 1 | 0 |" in text
    assert "| F1–F5 toplam | 3 | 1 | 1 | 1 | 0 | 0 |" in text
    assert "`F2_tag`" in text
