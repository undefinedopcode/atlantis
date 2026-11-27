#!/bin/bash
# make-session.sh SOCKET: a test tmux session "work" on its own tmux server
# (tmux -L SOCKET), never the default one. Two windows:
#   code: a shell in /tmp with 300 lines and a red marker | a shell in /usr
#         that printed in-usr, over `sleep 600` in /etc (a program that
#         isn't restarted)
#   logs: three shells side by side, in /var, /var/log and /opt
# End it with: tmux -L SOCKET kill-server
set -euo pipefail
K=${1:?usage: make-session.sh SOCKET}
t() { tmux -L "$K" "$@"; }
t -f /dev/null new-session -d -s work -n code -x 160 -y 48 -c /tmp 'exec /bin/sh'
t send-keys -t work:code 'seq 1 300 | sed "s/^/line /"; printf "\033[31mred marker\033[0m\n"' Enter
t split-window -h -t work:code -c /usr 'exec /bin/sh'
t send-keys -t work:code.1 'echo in-usr' Enter
t split-window -v -t work:code.1 -c /etc 'sleep 600'
t new-window -t work -n logs -c /var 'exec /bin/sh'
t split-window -h -t work:logs -c /var/log 'exec /bin/sh'
t split-window -h -t work:logs -c /opt 'exec /bin/sh'
t select-layout -t work:logs even-horizontal >/dev/null
t select-window -t work:code
sleep 1
t list-windows -t work -F '#{window_name} #{window_layout}'
