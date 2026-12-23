#!/usr/bin/env bash
# Local end-to-end check: CLI must flag the insecure demo and pass the secure one.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p bin
go build -o bin/verif0 ./cmd/verif0
go build -o bin/demo ./examples/demo-server
bin/demo -mode insecure -addr 127.0.0.1:18080 >/dev/null 2>&1 & P1=$!
bin/demo -mode secure -addr 127.0.0.1:18443 >/dev/null 2>&1 & P2=$!
trap 'kill $P1 $P2 2>/dev/null || true' EXIT
sleep 1

expect() { # expected-exit description cmd...
  local want=$1 desc=$2; shift 2
  set +e; "$@" >/dev/null 2>&1; local got=$?; set -e
  [ "$got" -eq "$want" ] && echo "ok   $desc" || { echo "FAIL $desc (exit $got, want $want)"; exit 1; }
}

expect 1 "scan flags vulnerable-app"   bin/verif0 scan examples/vulnerable-app
expect 0 "scan passes secure-app"      bin/verif0 scan examples/secure-app
expect 1 "score fails insecure demo"   bin/verif0 score --target http://127.0.0.1:18080 --protected /admin --min-score 70
expect 0 "score passes secure demo"    bin/verif0 score --target https://127.0.0.1:18443 --protected /admin --insecure --min-score 70
expect 1 "probe finds BOLA (insecure)" bin/verif0 probe --target http://127.0.0.1:18080 --path '/orders/{id}' --token-a token-a --token-b token-b --resource-b 2
expect 0 "probe clean (secure)"        bin/verif0 probe --insecure --target https://127.0.0.1:18443 --path '/orders/{id}' --token-a token-a --token-b token-b --resource-b 2

# Node fixtures are copied so /etc/shadow can be 0640 (git cannot store it).
T=$(mktemp -d); trap 'kill $P1 $P2 2>/dev/null || true; rm -rf "$T"' EXIT
cp -r examples/node-hardened examples/node-weak "$T"/
chmod 640 "$T"/node-hardened/etc/shadow "$T"/node-weak/etc/shadow
expect 0 "host passes hardened node"   bin/verif0 host --root "$T/node-hardened"
expect 1 "host fails weak node"        bin/verif0 host --root "$T/node-weak"
expect 0 "device passes compliant"     bin/verif0 device --report examples/device/compliant.json
expect 1 "device fails risky"          bin/verif0 device --report examples/device/risky.json
expect 1 "identity fails insecure IdP" bin/verif0 identity --issuer http://127.0.0.1:18080
expect 0 "identity passes secure IdP"  bin/verif0 identity --insecure --issuer https://127.0.0.1:18443
expect 0 "assess passes full secure stack" bin/verif0 assess --fail-on high --min-score 90 --insecure \
  --target https://127.0.0.1:18443 --protected /admin --issuer https://127.0.0.1:18443 \
  --host-root "$T/node-hardened" --device-report examples/device/compliant.json examples/secure-app
expect 1 "assess fails weak stack"     bin/verif0 assess --min-score 70 --target http://127.0.0.1:18080 --protected /admin \
  --host-root "$T/node-weak" --device-report examples/device/risky.json examples/vulnerable-app
echo "all e2e checks passed"
