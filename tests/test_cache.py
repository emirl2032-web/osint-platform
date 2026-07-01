import time

from osint.core import Cache


def test_set_get(tmp_path):
    c = Cache(tmp_path, ttl=60)
    key = c.key("GET", "https://x")
    assert c.get(key) is None
    c.set(key, {"a": 1})
    assert c.get(key) == {"a": 1}


def test_expiry(tmp_path):
    c = Cache(tmp_path, ttl=60)
    key = c.key("k")
    c.set(key, "v", ttl=1)
    assert c.get(key) == "v"
    time.sleep(1.1)
    assert c.get(key) is None


def test_disabled_when_ttl_zero(tmp_path):
    c = Cache(tmp_path, ttl=0)
    key = c.key("k")
    c.set(key, "v")
    assert c.get(key) is None


def test_clear(tmp_path):
    c = Cache(tmp_path, ttl=60)
    c.set(c.key("a"), 1)
    c.set(c.key("b"), 2)
    assert c.clear() >= 1


def test_disk_persistence(tmp_path):
    k = Cache(tmp_path, ttl=60).key("shared")
    Cache(tmp_path, ttl=60).set(k, "persisted")
    assert Cache(tmp_path, ttl=60).get(k) == "persisted"
