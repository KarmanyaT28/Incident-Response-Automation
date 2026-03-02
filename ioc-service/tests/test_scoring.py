from ioc_service.src.scoring import score_ioc

def test_score_mock_vt_malicious():
    s, v = score_ioc("domain", {"virustotal": {"mode":"mock", "reputation":"malicious"}})
    assert s >= 70
    assert v in ("malicious","suspicious")
