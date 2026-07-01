from osint.core import _miniyaml


def test_scalars():
    assert _miniyaml.loads("a: 1\nb: true\nc: hello\nd: null") == {
        "a": 1, "b": True, "c": "hello", "d": None}


def test_nested_and_sequences():
    text = """
name: demo
steps:
  - id: one
    plugin: dns
  - id: two
    plugin: whois
    input: $one
tags: [a, b, c]
"""
    data = _miniyaml.loads(text)
    assert data["name"] == "demo"
    assert [s["id"] for s in data["steps"]] == ["one", "two"]
    assert data["steps"][1]["input"] == "$one"
    assert data["tags"] == ["a", "b", "c"]


def test_comments_and_blank_lines():
    text = "# comment\nkey: value  # trailing\n\nother: 2\n"
    assert _miniyaml.loads(text) == {"key": "value", "other": 2}


def test_dump_roundtrip():
    obj = {"name": "x", "steps": [{"id": "a", "plugin": "dns"}], "flag": True}
    assert _miniyaml.loads(_miniyaml.dumps(obj)) == obj
