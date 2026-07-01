#!/usr/bin/env node
/*
 * A polyglot osint-platform plugin in Node.js.
 *
 * Protocol (see core/registry.py):
 *   stdin  <- {"target": {"type":"ip","value":"1.2.3.4"}, "config": {...}}
 *   stdout -> {"entities":[...], "edges":[...], "evidence":[...], "data":{...}}
 */
const dns = require("dns").promises;

let buf = "";
process.stdin.on("data", (d) => (buf += d));
process.stdin.on("end", async () => {
  const out = { entities: [], edges: [], evidence: [], data: {} };
  try {
    const { target } = JSON.parse(buf || "{}");
    const names = await dns.reverse(target.value);
    for (const name of names) {
      out.entities.push({ type: "domain", value: name, confidence: 0.8 });
    }
    out.data.ptr = names;
    out.evidence.push({
      kind: "reverse_dns",
      summary: `PTR for ${target.value}: ${names.join(", ")}`,
    });
  } catch (e) {
    out.data.error = String(e);
  }
  process.stdout.write(JSON.stringify(out));
});
