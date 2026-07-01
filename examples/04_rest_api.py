"""Example 3 — talk to a running REST API from Python.

Start the API in another terminal first:

    osint serve                 # http://127.0.0.1:8787

Then:

    python examples/04_rest_api.py
"""
from osint.sdk import RemoteClient

api = RemoteClient("http://127.0.0.1:8787")  # add api_key="…" if configured

print("health:", api.health())
print("plugins:", [p["name"] for p in api.plugins()])

result = api.investigate("example.com", save=True)
print("entities:", result["stats"]["entities"])
print("saved as:", result.get("investigation_id"))

print("saved investigations:", api.investigations()["total"])
print("search 'example':", len(api.search("example")["hits"]), "hits")
