#!/usr/bin/env bash
# Usage: bash lab/run.sh after authorization. See docs/lab.md.
set -euo pipefail
set +x
umask 077
: "${SPLUNK_START_ARGS:?Provide authorized Splunk startup settings}"
: "${SPLUNK_GENERAL_TERMS:?Provide authorized Splunk terms settings}"
image=splunk/splunk:10.9.0@sha256:e8d1397d30c894e4ed911cfb1a9f768b5cd1907e64f1e75c49c24f6a48711bbb
base=/opt/splunk/etc
scratch=$(mktemp -d)
net=dispatch-$(openssl rand -hex 6)
spl=$net-server
sink=$net-receiver
probe=$net-probe
tool=$net:local
cleanup() {
  docker rm -fv "$probe" "$sink" "$spl" >/dev/null 2>&1 || true
  docker network rm "$net" >/dev/null 2>&1 || true
  docker image rm "$tool" >/dev/null 2>&1 || true
  rm -rf -- "$scratch"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
wait_ready() {
  local tries
  # First boot on an emulated CPU can take longer than the image health grace.
  # The scheduled-event clocks start only after both health checks pass.
  for tries in {1..300}; do
    if [[ $(docker inspect --format '{{.State.Health.Status}}' "$spl") == healthy ]]; then return; fi
    if [[ $(docker inspect --format '{{.State.Running}}' "$spl") != true ]]; then
      echo "Splunk exited. Verify licensing, architecture and memory." >&2
      return 1
    fi
    sleep 5
  done
  echo "Timed out waiting for Splunk health." >&2
  return 1
}
wait_receiver() {
  local tries
  for tries in {1..10}; do
    if docker exec "$sink" python3 -B -c '
import http.client
connection = http.client.HTTPConnection("127.0.0.1", 8787, timeout=2)
connection.request("GET", "/health")
assert connection.getresponse().status == 200
' 2>/dev/null; then return; fi
    sleep 1
  done
  echo "Receipt service unavailable." >&2
  return 1
}
run() { docker exec "$probe" python3 -B -m canary "$@"; }

docker network create --internal "$net" >/dev/null
mkdir "$scratch"/{defaults,private,system}
python3 - "$scratch" <<'PY'
import pathlib, secrets, sys, uuid
p = pathlib.Path(sys.argv[1])
password = secrets.token_hex(24)+"Rq9!"
token = str(uuid.uuid4())
(p/"defaults/default.yml").write_text(f"splunk:\n  password: '{password}'\n")
(p/"private/login").write_text("admin:"+password)
(p/"private/hec").write_text(token)
(p/"system/inputs.conf").write_text(f"""[http]
disabled = 0
enableSSL = 1
port = 8088

[http://dispatch]
disabled = 0
token = {token}
index = dispatch_lab
indexes = dispatch_lab
""")
PY
# Start with a file in the container only. No password in Docker arguments or environment.
docker create --platform linux/amd64 --network "$net" --network-alias splunk \
  --hostname splunk --name "$spl" -e SPLUNK_START_ARGS -e SPLUNK_GENERAL_TERMS "$image" >/dev/null
chmod 755 "$scratch/defaults"
chmod 644 "$scratch/defaults/default.yml"
docker cp "$scratch/defaults" "$spl:/tmp/"
docker start "$spl" >/dev/null
echo 'Waiting for initial Splunk startup'
docker build -q -t "$tool" .
docker run -d --name "$sink" --network "$net" --network-alias receipt --cap-drop ALL \
  --security-opt no-new-privileges "$tool" receive --bind 0.0.0.0 --db /tmp/receipts.sqlite >/dev/null
docker run -d --name "$probe" --network "$net" --cap-drop ALL \
  --security-opt no-new-privileges --entrypoint sleep "$tool" 7200 >/dev/null

(
  cd "$scratch"
  cat > ca.cfg <<'EOF'
[req]
distinguished_name = dn
x509_extensions = root
[dn]
[root]
basicConstraints = critical,CA:TRUE,pathlen:0
subjectKeyIdentifier = hash
keyUsage = critical,keyCertSign,cRLSign
EOF
  openssl req -config ca.cfg -new -x509 -newkey rsa:3072 -nodes -days 2 -subj /CN=dispatch-lab-ca \
    -keyout ca.key -out private/ca.crt 2>/dev/null
  openssl req -new -newkey rsa:3072 -nodes -subj /CN=splunk -keyout leaf.key -out leaf.csr 2>/dev/null
  cat > extensions <<'EOF'
subjectAltName = DNS:splunk,DNS:localhost,IP:127.0.0.1
extendedKeyUsage = serverAuth
keyUsage = critical,digitalSignature,keyEncipherment
basicConstraints = critical,CA:FALSE
authorityKeyIdentifier = keyid:always
subjectKeyIdentifier = hash
EOF
  openssl x509 -req -in leaf.csr -CA private/ca.crt -CAkey ca.key -CAcreateserial \
      -days 2 -extfile extensions -out leaf.crt 2>/dev/null
  openssl verify -x509_strict -verify_hostname splunk -CAfile private/ca.crt leaf.crt
  cat leaf.crt leaf.key private/ca.crt > server.pem
)
COPYFILE_DISABLE=1 tar -C "$scratch" -cf - private | docker exec -i "$probe" tar -C /tmp -xf -
wait_ready
echo 'Installing scoped app, HTTPS certificate and exact webhook allowlist'
docker cp splunk/dispatch_monitor "$spl:$base/apps/"
docker cp "$scratch/server.pem" "$spl:$base/auth/dispatch.pem"
docker cp "$scratch/system/inputs.conf" "$spl:/tmp/dispatch-inputs"
docker cp lab/alert_actions.conf "$spl:/tmp/dispatch-actions"
docker exec -u 0 "$spl" sh -ec '
  cd /opt/splunk/etc
  mkdir -p apps/splunk_httpinput/local
  cat /tmp/dispatch-inputs > apps/splunk_httpinput/local/inputs.conf
  cat /tmp/dispatch-actions >> system/local/alert_actions.conf
  printf "\n[sslConfig]\nserverCert = /opt/splunk/etc/auth/dispatch.pem\nsslPassword =\n" >> system/local/server.conf
  chown -R splunk apps/dispatch_monitor apps/splunk_httpinput/local auth/dispatch.pem system/local
  chmod 600 auth/dispatch.pem apps/splunk_httpinput/local/inputs.conf
'
docker restart -t 60 "$spl" >/dev/null
wait_ready
echo 'Checking REST and saved search'
run preflight --secrets /tmp/private
probe_args=(--db /tmp/expected.sqlite --secrets /tmp/private)
wait_receiver
echo 'Positive and control pair, with receiver stopped at delivery'
run emit "${probe_args[@]}"
run watch --db /tmp/expected.sqlite
docker stop -t 2 "$sink" >/dev/null
result=0
run check "${probe_args[@]}" --wait | tee "$scratch/outage" || result=$?
[[ $result == 1 ]] || { echo 'Unexpected outage result' >&2; exit 1; }
python3 lab/verify.py "$scratch" outage
docker start "$sink" >/dev/null
wait_receiver
echo 'Fresh pair and an independent parcel after receiver recovery'
run emit "${probe_args[@]}"
docker exec -i "$probe" python3 -B - < lab/peer.py > "$scratch/peer"
run check "${probe_args[@]}" --wait | tee "$scratch/recovery"
python3 lab/verify.py "$scratch" recovery
