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
  init|init-project|scan|process|report|revalidate|enrich|triage|status|export|metrics|sandbox|sandbox-all)
    cd /work
    exec /opt/deepsec/node_modules/.bin/tsx /opt/deepsec/packages/deepsec/src/cli.ts "$@"
    ;;
  *)
    exec "$@"
    ;;
esac
