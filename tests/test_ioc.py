from osint.plugins.ioc_extract import extract_iocs, refang
from tests.conftest import SAMPLE_TEXT


def test_refang():
    assert refang("hxxp://a[.]b") == "http://a.b"
    assert refang("evil[dot]com") == "evil.com"
    assert refang("user[at]host") == "user@host"


def test_extract_basic_types():
    iocs = extract_iocs(SAMPLE_TEXT)
    assert "185.220.101.5" in iocs["ip"]
    assert "admin@bad-domain.com" in iocs["email"]
    assert "malware.example.com" in iocs["url"][0]
    assert "44d88612fea8a8f36de82e1278abb02f" in iocs["hash"]
    assert "CVE-2021-44228" in iocs["cve"][0].upper()
    assert any(w.startswith("bc1") for w in iocs["crypto_wallet"])


def test_defanged_domains_recovered():
    iocs = extract_iocs(SAMPLE_TEXT)
    assert "evil.net" in iocs["domain"]
    assert "malware.example.com" in iocs["domain"]


def test_file_extension_not_a_domain():
    iocs = extract_iocs("see report.pdf and data.csv")
    assert "report.pdf" not in iocs.get("domain", [])


def test_cve_tail_not_phone():
    iocs = extract_iocs("CVE-2021-44228 is log4shell")
    assert "phone" not in iocs  # the numeric tail must not become a phone number


def test_ip_not_phone():
    iocs = extract_iocs("host 192.168.10.24 only")
    assert "192.168.10.24" in iocs["ip"]
    assert "phone" not in iocs


def test_real_phone_detected():
    iocs = extract_iocs("call me at +1 (415) 555-2671 tomorrow")
    assert "phone" in iocs


def test_empty_text():
    assert extract_iocs("") == {}
