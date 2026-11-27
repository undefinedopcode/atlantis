#!/bin/bash
# check.sh SOCKET SERVER [CLI]: import tmux session "work" (from
# make-session.sh) into SERVER with tmux2rex.py, show each window and, for
# each block, its scrollback (line 1, the red marker, in-usr) and working
# directory, then destroy the session. CLI is a Rex-compatible command line
# (default: atlantis; rex works too). Point it at a server of your own
# (--listen 127.0.0.1:PORT --socket "" --state-dir DIR), not your real one.
set -uo pipefail
K=${1:?usage: check.sh SOCKET SERVER [CLI]}; SERVER=${2:?usage: check.sh SOCKET SERVER [CLI]}; CLI=${3:-atlantis}
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
R() { "$CLI" -S "$SERVER" "$@"; }
python3 -I "$HERE/tmux2rex.py" "$K" work "$WORK/dump" > "$WORK/request.json" || exit 1
SID=$(R api call session.create @"$WORK/request.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["session_id"])') || exit 1
echo "== $SID"; sleep 2
R api call -s "$SID" session.view > "$WORK/view.json"
python3 - "$WORK/view.json" > "$WORK/blocks.txt" <<'PY'
import json,sys
v=json.load(open(sys.argv[1]))
def walk(n):
    if "block_id" in n: print(n["block_id"])
    elif "split" in n: walk(n["split"]["before"]); walk(n["split"]["after"])
for w in v["windows"]:
    print("#", w.get("label"), "(active)" if w["window_id"]==v.get("active_window_id") else "")
    for l in w["layers"]:
        if l.get("layout"): walk(l["layout"])
PY
while read -r B rest; do
  if [ "$B" = "#" ]; then echo " window $rest"; continue; fi
  R api call -s "$SID" com.superlogical.terminal.format "{\"block_id\":\"$B\",\"args\":{\"trim\":true}}" 2>&1 | python3 -c '
import json,sys
raw=sys.stdin.read()
try: d=json.loads(raw); t=d.get("text") or d.get("content") or ""
except Exception: print("   ?", raw[:300]); sys.exit()
lines=[l for l in t.splitlines() if l.strip()]
print("   block: %3d lines | line 1: %s | red marker: %s | in-usr: %s" % (len(lines), "line 1" in lines, any("red marker" in l for l in lines), "in-usr" in lines))'
  echo "     $(R api call -s "$SID" com.superlogical.terminal.pwd "{\"block_id\":\"$B\"}" 2>&1 | head -c 200)"
done < "$WORK/blocks.txt"
echo "  dump files left: $(ls "$WORK/dump" 2>/dev/null | wc -l)"
R api call -s "$SID" session.destroy >/dev/null 2>&1
