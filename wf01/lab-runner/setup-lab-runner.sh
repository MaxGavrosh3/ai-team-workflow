#!/bin/bash
# User-level setup of the sz-lab-v1 runner (no root). Idempotent. Does not start or enable anything.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
install -d -m 0700 ~/.local/lib/sz-lab ~/.local/state/sz-lab-runner ~/.config/sz-lab
install -d -m 0750 ~/sz-lab ~/sz-lab/work
install -m 0644 "$HERE/sz_lab_runner.py" "$HERE/egress_proxy.py" ~/.local/lib/sz-lab/
install -d -m 0755 ~/.config/systemd/user
install -m 0644 "$HERE/systemd/sz-lab-runner@.service" "$HERE/systemd/sz-lab-runner@.timer" ~/.config/systemd/user/
docker build -q -t sz-lab-exec:1 -f "$HERE/Dockerfile.exec" "$HERE" >/dev/null
docker network inspect sz-lab-int >/dev/null 2>&1 || docker network create --internal sz-lab-int >/dev/null
docker network inspect sz-lab-egress >/dev/null 2>&1 || docker network create sz-lab-egress >/dev/null
if ! docker container inspect sz-lab-proxy >/dev/null 2>&1; then
  docker run -d --name sz-lab-proxy --restart unless-stopped --network sz-lab-egress --cap-drop ALL \
    --security-opt no-new-privileges --read-only --pids-limit 128 --memory 128m \
    -v "$HOME/.local/lib/sz-lab/egress_proxy.py:/opt/egress_proxy.py:ro" sz-lab-exec:1 \
    python3 -I /opt/egress_proxy.py 3128 api.anthropic.com >/dev/null
  docker network connect --alias sz-lab-proxy sz-lab-int sz-lab-proxy
fi
systemctl --user daemon-reload
echo "ready: token file ~/.config/sz-lab/claude.env (0600) is created by the owner; timers stay disabled"
