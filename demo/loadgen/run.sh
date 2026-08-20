#!/usr/bin/env bash

set -euo pipefail

DURATION=${DURATION:-2m}

CHECKOUT_URL=${CHECKOUT_URL:-http://checkout:8080/checkout}
CART_URL=${CART_URL:-http://cart:8080/price}
REPORTING_URL=${REPORTING_URL:-http://reporting:8080/report}

CHECKOUT_RPS=${CHECKOUT_RPS:-1000}
CART_RPS=${CART_RPS:-240}
REPORTING_RPS=${REPORTING_RPS:-1/90s}

TOLERANCE=${TOLERANCE:-0.95}
MIN_GRADED=${MIN_GRADED:-100}
READY_TIMEOUT=${READY_TIMEOUT:-60}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

wait_ready() {
  local name=$1 url=$2 health
  health="$(echo "$url" | sed -E 's#(https?://[^/]+).*#\1#')/healthz"

  local waited=0
  until curl -fsS -o /dev/null --max-time 2 "$health"; do
    if [ "$waited" -ge "$READY_TIMEOUT" ]; then
      echo "loadgen: $name never answered $health within ${READY_TIMEOUT}s" >&2
      return 1
    fi
    sleep 1
    waited=$((waited + 1))
  done
  echo "    $name ready at $health"
}

write_checkout_targets() {
  local file=$1 body="$work/order.json"
  cat > "$body" <<'JSON'
{"id":"ord-1","items":[{"sku":"SKU-1042","qty":1,"unitCent":2499},{"sku":"SKU-7781","qty":2,"unitCent":1150}]}
JSON

  : > "$file"
  local locale
  for locale in \
    "en-US,en;q=0.9" \
    "de-DE,de;q=0.9,en;q=0.8" \
    "fr-FR,fr;q=0.9,en-US;q=0.8,en;q=0.7" \
    "pt-BR,pt;q=0.9,en;q=0.8" \
    "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7" \
    "en-GB,en;q=0.9,de;q=0.5"
  do
    cat >> "$file" <<EOF
POST $CHECKOUT_URL
Accept-Language: $locale
Content-Type: application/json
@$body

EOF
  done
}

write_cart_targets() {
  local file=$1 tier
  : > "$file"
  for tier in standard gold staff; do
    cat > "$work/cart-$tier.json" <<JSON
{"id":"cart-$tier","customer":"cust-7","tier":"$tier","lines":[{"sku":"SKU-1042","qty":1,"unitCent":2499},{"sku":"SKU-7781","qty":3,"unitCent":1150},{"sku":"SKU-3390","qty":1,"unitCent":8999}]}
JSON
    cat >> "$file" <<EOF
POST $CART_URL
Content-Type: application/json
@$work/cart-$tier.json

EOF
  done
}

write_reporting_targets() {
  local file=$1 body="$work/telemetry.json"
  cat > "$body" <<'JSON'
{"service":"checkout","meta":{"region":"eu-west-1","version":"1.4.2","collected_at":"2026-08-10T12:00:00Z"},"totals":{"orders":184213,"refunds":771},"instances":[{"id":"a","healthy":true,"latency_ms":12.4,"zone":"eu-west-1a"},{"id":"b","healthy":false,"latency_ms":98.1,"zone":"eu-west-1b"},{"id":"c","healthy":true,"latency_ms":7.7,"zone":"eu-west-1c"},{"id":"d","healthy":true,"latency_ms":21.9,"zone":"eu-west-1a"},{"id":"e","healthy":true,"latency_ms":15.2,"zone":"eu-west-1b"}]}
JSON

  cat > "$file" <<EOF
POST $REPORTING_URL
Content-Type: application/json
@$body
EOF
}

attack() {
  local name=$1 rate=$2 targets=$3
  vegeta attack -targets="$targets" -rate="$rate" -duration="$DURATION" -keepalive \
    | vegeta report -type=json > "$work/$name.json"
}

grade() {
  local name=$1 want=$2
  local rate success requests

  rate=$(jq -r '.rate'     "$work/$name.json")
  success=$(jq -r '.success' "$work/$name.json")
  requests=$(jq -r '.requests' "$work/$name.json")

  printf '%-10s %12s %12.2f %10d %11.2f%%\n' \
    "$name" "$want" "$rate" "$requests" "$(echo "$success * 100" | bc -l)"

  if [ "$(echo "$success < 1" | bc -l)" = 1 ]; then
    echo "FAIL  $name: only $(echo "$success * 100" | bc -l)% of requests succeeded" >> "$work/failures"
  fi

  if [ "$requests" -lt "$MIN_GRADED" ]; then
    return 0
  fi

  case "$want" in
    *[!0-9.]*) return 0 ;;
  esac

  local floor
  floor=$(echo "$want * $TOLERANCE" | bc -l)
  if [ "$(echo "$rate < $floor" | bc -l)" = 1 ]; then
    {
      printf 'FAIL  %s delivered %.1f rps against a requested %s (floor %.1f) — the margin\n' \
        "$name" "$rate" "$want" "$floor"
      printf '      above the profiler sampling floor is gone, so a missing row says nothing\n'
    } >> "$work/failures"
  fi
}

echo "==> waiting for the fleet"
wait_ready checkout  "$CHECKOUT_URL"
wait_ready cart      "$CART_URL"
wait_ready reporting "$REPORTING_URL"

write_checkout_targets  "$work/checkout.txt"
write_cart_targets      "$work/cart.txt"
write_reporting_targets "$work/reporting.txt"

if [ "$DURATION" = "0" ]; then
  echo "==> producing until stopped — checkout $CHECKOUT_RPS/s, cart $CART_RPS/s, reporting $REPORTING_RPS"
  vegeta attack -targets="$work/checkout.txt"  -rate="$CHECKOUT_RPS"  -duration=0 -keepalive > /dev/null &
  vegeta attack -targets="$work/cart.txt"      -rate="$CART_RPS"      -duration=0 -keepalive > /dev/null &
  vegeta attack -targets="$work/reporting.txt" -rate="$REPORTING_RPS" -duration=0 -keepalive > /dev/null &
  wait
  exit 0
fi

echo "==> producing for $DURATION — checkout $CHECKOUT_RPS/s, cart $CART_RPS/s, reporting $REPORTING_RPS"

attack checkout  "$CHECKOUT_RPS"  "$work/checkout.txt"  &
attack cart      "$CART_RPS"      "$work/cart.txt"      &
attack reporting "$REPORTING_RPS" "$work/reporting.txt" &
wait

echo
printf '%-10s %12s %12s %10s %12s\n' TARGET WANT/S GOT/S REQUESTS SUCCESS
printf '%s\n' "--------------------------------------------------------------------"
grade checkout  "$CHECKOUT_RPS"
grade cart      "$CART_RPS"
grade reporting "$REPORTING_RPS"
printf '%s\n' "--------------------------------------------------------------------"

if [ -s "$work/failures" ]; then
  cat "$work/failures"
  exit 1
fi
echo "OK — $DURATION of load across 3 targets"
