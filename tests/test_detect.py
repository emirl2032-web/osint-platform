import pytest

from osint.core import EntityType
from osint.core.detect import infer_entity_type


@pytest.mark.parametrize("value,expected", [
    ("example.com", EntityType.DOMAIN),
    ("sub.example.co.uk", EntityType.DOMAIN),
    ("8.8.8.8", EntityType.IP),
    ("2001:4860:4860::8888", EntityType.IP),
    ("https://example.com/path", EntityType.URL),
    ("user@example.com", EntityType.EMAIL),
    ("CVE-2021-44228", EntityType.CVE),
    ("44d88612fea8a8f36de82e1278abb02f", EntityType.HASH),
    ("@some_handle", EntityType.USERNAME),
    ("hello world this is text", EntityType.TEXT),
])
def test_infer(value, expected):
    assert infer_entity_type(value) == expected
