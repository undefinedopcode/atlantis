#!/usr/bin/env python3
"""
tmux2rex: proof of concept. Read a tmux session and print a Rex
session.create request that rebuilds it: one window per tmux window, the
same split tree and ratios, each pane in its working directory, with its
scrollback shown again (cat'd from a file before the shell starts).

  tmux2rex.py SOCKET SESSION DUMPDIR > request.json
  rex -S SERVER api call session.create @request.json

Programs other than a shell are reported (on stderr), not restarted.
"""
import json
import os
import re
import subprocess
import sys

SHELLS = {"sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "nu"}
FLAVOR = "com.superlogical.terminal.shell"


def tmux(sock, *args):
    return subprocess.run(["tmux", "-L", sock, *args], check=True, capture_output=True, text=True).stdout


# --- tmux's layout string -------------------------------------------------
# "a3f2,160x48,0,0{80x48,0,0,1,79x48,81,0[79x24,81,0,2,79x23,81,25,3]}"
# A cell is WxH,X,Y then either ",PANEID" (a pane), "{...}" (side by side) or
# "[...]" (stacked), children separated by commas.

def parse_layout(s):
    # tmux's development builds (next-3.9) give the layout as JSON:
    # {"V":2,"L":{"t":"h"|"v"|"p","w","h","c":[...],"I":"%3"}}.
    if s.startswith("{"):
        def conv(n):
            if n["t"] == "p":
                return {"w": n["w"], "h": n["h"], "pane": n["I"]}
            return {"w": n["w"], "h": n["h"], "kind": n["t"], "kids": [conv(k) for k in n["c"]]}
        return conv(json.loads(s)["L"])
    s = s.split(",", 1)[1]  # drop the checksum
    pos = 0

    def cell():
        nonlocal pos
        m = re.compile(r"(\d+)x(\d+),(\d+),(\d+)").match(s, pos)
        w, h = int(m.group(1)), int(m.group(2))
        pos = m.end()
        if pos < len(s) and s[pos] in "{[":
            kind = "h" if s[pos] == "{" else "v"
            close = "}" if kind == "h" else "]"
            pos += 1
            kids = [cell()]
            while s[pos] == ",":
                pos += 1
                kids.append(cell())
            assert s[pos] == close
            pos += 1
            return {"w": w, "h": h, "kind": kind, "kids": kids}
        m = re.compile(r",(\d+)").match(s, pos)
        pos = m.end()
        return {"w": w, "h": h, "pane": "%" + m.group(1)}

    return cell()


def to_rex(node, panes):
    """tmux's n-ary splits as Rex's binary ones: first child | the rest."""
    if "pane" in node:
        return {"block": panes[node["pane"]]}
    kids = node["kids"]
    if len(kids) == 1:
        return to_rex(kids[0], panes)
    horizontal = node["kind"] == "h"
    size = lambda n: n["w"] if horizontal else n["h"]
    total = sum(size(k) for k in kids)
    rest = {"w": node["w"], "h": node["h"], "kind": node["kind"], "kids": kids[1:]}
    return {"split": {"direction": "horizontal" if horizontal else "vertical",
                      "ratio": round(size(kids[0]) / total, 4),
                      "before": to_rex(kids[0], panes),
                      "after": to_rex(rest, panes)}}


def main():
    sock, session, dumpdir = sys.argv[1:4]
    os.makedirs(dumpdir, exist_ok=True)
    fmt = "\t".join(["#{pane_id}", "#{pane_current_path}", "#{pane_current_command}", "#{pane_pid}"])
    panes = {}
    for line in tmux(sock, "list-panes", "-s", "-t", session, "-F", fmt).splitlines():
        pid, cwd, cmd, ppid = line.split("\t")
        dump = os.path.join(dumpdir, pid.lstrip("%") + ".vt")
        # History and screen, with colours (-e), wrapped lines joined (-J).
        with open(dump, "w") as f:
            f.write(tmux(sock, "capture-pane", "-p", "-e", "-J", "-S", "-", "-t", pid))
        if cmd not in SHELLS:
            print(f"{pid}: runs {cmd!r} in {cwd}; not restarted", file=sys.stderr)
        panes[pid] = {"flavor": FLAVOR, "label": cmd,
                      "options": {"cwd": cwd, "shell": "none",
                                  "command": ["/bin/sh", "-c",
                                              'cat "$1"; rm -f "$1"; exec "${SHELL:-/bin/sh}" -l', "sh", dump]}}
    windows = []
    for line in tmux(sock, "list-windows", "-t", session, "-F", "#{window_name}\t#{window_layout}\t#{window_active}").splitlines():
        name, layout, active = line.split("\t")
        windows.append((active == "1", {"window_label": name, "layout": to_rex(parse_layout(layout), panes)}))
    # Rex makes the last window the active one.
    windows.sort(key=lambda w: w[0])
    json.dump({"label": session, "initial_windows": [w for _, w in windows]}, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
