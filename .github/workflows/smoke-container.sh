#!/usr/bin/env bash
# Verify the runtime user can persist and recover a full ledger.
set -euo pipefail
image=${1:?expected image name}
volume=$(docker volume create)
container=
cleanup() {
    if [[ -n "$container" ]]; then
        docker rm -f "$container" >/dev/null
    fi
    docker volume rm "$volume" >/dev/null
}
trap cleanup EXIT

export HELM_SECRET_KEY
HELM_SECRET_KEY=$(openssl rand -hex 32)
start_node() {
    container=$(docker run -d --mount "type=volume,src=$volume,dst=/home/helm" \
        -e HELM_SECRET_KEY -e HELM_PEER_DISCOVERY=explicit \
        -e HELM_MINING_ENABLED="$1" -e HELM_MINING_LAZY=false \
        -e HELM_API_BIND=0.0.0.0 -p 127.0.0.1::3333 "$image")
    local address
    address=$(docker port "$container" 3333/tcp)
    for _ in {1..30}; do
        if tip=$(curl -fs --max-time 2 "http://$address/info" | \
            jq -er 'select(.tip_height > 0) | .tip_hash // empty'); then
            echo "Observed Tip $tip"
            return 0
        fi
        sleep 1
    done
    docker logs "$container"
    return 1
}

start_node true
mined=$tip
docker stop "$container" >/dev/null
if [[ $(docker inspect --format '{{.State.ExitCode}}' "$container") != 0 ]]; then
    docker logs "$container"
    exit 1
fi
docker rm "$container" >/dev/null
container=
start_node false
[[ "$tip" == "$mined" ]]
echo "Recovered Tip $tip"
