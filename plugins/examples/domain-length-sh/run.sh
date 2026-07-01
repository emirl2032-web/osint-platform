#!/usr/bin/env sh
# A polyglot osint-platform plugin in pure POSIX shell.
#   stdin  <- {"target":{"type":"domain","value":"example.com"}, "config":{}}
#   stdout -> {"entities":[...], "data":{...}}
# Extracts the target value with sed (no JSON library needed) and reports length.
input=$(cat)
value=$(printf '%s' "$input" | sed -n 's/.*"value"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')
len=$(printf '%s' "$value" | awk '{print length($0)}')
printf '{"entities":[{"type":"technology","value":"name_length:%s","confidence":0.4}],"data":{"length":%s}}' "$len" "$len"
