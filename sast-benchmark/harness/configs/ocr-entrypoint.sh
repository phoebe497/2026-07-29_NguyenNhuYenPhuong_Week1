#!/bin/sh
set -eu

host_ip="$(getent ahostsv4 host.docker.internal | awk 'NR==1 { print $1 }')"
if [ -z "$host_ip" ]; then
  echo "Cannot resolve host.docker.internal" >&2
  exit 70
fi

iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -p tcp -d "$host_ip" --dport 20128 -j ACCEPT

case "${1:-}" in
  batch-scan)
    manifest="${2:?batch manifest path is required}"
    rule="${3:?rule path is required}"
    paths="$(paste -sd, "$manifest")"
    exec /usr/local/bin/ocr scan \
      --repo /source \
      --path "$paths" \
      --rule "$rule" \
      --model gc/gemini-2.5-flash \
      --concurrency 1 \
      --timeout 15 \
      --no-plan \
      --no-dedup \
      --audience agent \
      --format json
    ;;
  scan|s|review|r|config|session|delegate)
    exec /usr/local/bin/ocr "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
