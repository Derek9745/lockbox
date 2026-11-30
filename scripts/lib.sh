root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
work="$(mktemp -d)"
pids=()

require() {
  for tool in "$@"; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
  done
}

stop() {
  trap - EXIT INT TERM
  for pid in "${pids[@]:-}"; do
    kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  rm -rf "$work"
}
trap stop EXIT
trap 'exit 130' INT TERM

start() {
  "$@" &
  last_pid="$!"
  pids+=("$last_pid")
}

listening() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

launch() {
  local name="$1" port="$2"
  shift 2
  if listening "$port"; then
    echo "Port $port is already in use, so the $name cannot start." >&2
    exit 1
  fi
  start "$@" >"$work/$name.log" 2>&1
  for _ in $(seq 1 40); do
    if ! kill -0 "$last_pid" 2>/dev/null; then
      echo "The $name stopped at startup:" >&2
      cat "$work/$name.log" >&2
      exit 1
    fi
    listening "$port" && return 0
    sleep 0.25
  done
  echo "The $name is not listening on port $port." >&2
  exit 1
}

quick_tunnel() {
  local port="$1" log="$2"
  start cloudflared tunnel --no-autoupdate --url "http://127.0.0.1:$port" >"$log" 2>&1
  for _ in $(seq 1 80); do
    tunnel_url="$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$log" | head -1 || true)"
    [ -n "$tunnel_url" ] && return 0
    sleep 0.5
  done
  echo "No tunnel address found, see $log" >&2
  exit 1
}

named_tunnel() {
  local token="$1" hostname="$2" log="$3"
  if [ -z "$hostname" ]; then
    echo "A tunnel token needs its hostname too." >&2
    exit 1
  fi
  TUNNEL_TOKEN="$token" start cloudflared tunnel --no-autoupdate run >"$log" 2>&1
  for _ in $(seq 1 80); do
    if ! kill -0 "$last_pid" 2>/dev/null; then
      echo "The tunnel stopped at startup:" >&2
      cat "$log" >&2
      exit 1
    fi
    if grep -q 'Registered tunnel connection' "$log"; then
      tunnel_url="https://$hostname"
      return 0
    fi
    sleep 0.5
  done
  echo "The tunnel did not connect, see $log" >&2
  exit 1
}

tunnel() {
  local port="$1" token="$2" hostname="$3" log="$work/tunnel-$1.log"
  tunnel_url=""
  if [ -n "$token" ]; then
    named_tunnel "$token" "$hostname" "$log"
  else
    quick_tunnel "$port" "$log"
  fi
}
