#!/usr/bin/env bash
# End-to-end test of the skill's two scripts. Needs python3, openssl and (for part 2) docker compose.
#   ./run-tests.sh            both parts
#   SKIP_DOCKER=1 ./run-tests.sh   part 1 only
set -uo pipefail
cd "$(dirname "$0")"
S=../scripts; fail=0
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; fail=1; }
has() { grep -q "$2" <<<"$1" && ok "$3" || bad "$3"; }

echo "== 1. static repo audit =="
T=$(mktemp -d); trap 'rm -rf "$T"; [ -z "${SKIP_DOCKER:-}" ] && docker compose down -v >/dev/null 2>&1' EXIT
cp -R sample-site "$T/site"
# runtime fixtures: a private key and a P-256 CA cert. Generated here so nothing secret is committed.
openssl ecparam -name prime256v1 -genkey -noout -out "$T/site/deploy.key" 2>/dev/null
openssl req -new -x509 -key "$T/site/deploy.key" -subj /CN=p256-ca -days 2 -addext basicConstraints=critical,CA:TRUE -out "$T/site/ca.crt" 2>/dev/null
J=$(python3 -I $S/pq_repo_audit.py "$T/site" --json); rc=$?
[ $rc -eq 1 ] && ok "exit 1 on high+ findings" || bad "exit code was $rc"
for r in PQ-KEY-LEAK PQ-P256-CERT PQ-P256-NAME PQ-ES256 PQ-ED25519 PQ-RSA-2048 PQ-TLS-OLD PQ-LEGACY-CIPHER PQ-NO-HYBRID PQ-EDGE-MANAGED; do
  has "$J" "\"$r\"" "rule $r fires"
done
for r in PQ-IAC-DEFAULT-POLICY PQ-IAC-OLD-POLICY PQ-ACM-P256; do
  has "$J" "\"$r\"" "rule $r fires"
done
sev() { python3 -I -c 'import json,sys; sys.exit(0 if any(x["rule"]==sys.argv[1] and x["severity"]==sys.argv[2] and x["file"].startswith(sys.argv[3]) for x in json.load(sys.stdin)["findings"]) else 1)' "$2" "$3" "$4" <<<"$1"; }
sev "$J" PQ-IAC-DEFAULT-POLICY high infra/ && ok "PQ-IAC-DEFAULT-POLICY is high on IaC" || bad "PQ-IAC-DEFAULT-POLICY severity on IaC"
sev "$J" PQ-TLS-OLD high infra/ && ok "IaC PQ-TLS-OLD is high" || bad "IaC PQ-TLS-OLD severity"
has "$J" '"ELBSecurityPolicy-2016-08"' "old ELB policy flagged in Terraform"
has "$J" '"infra/stack.yaml"' "CloudFormation template audited"
C=$(python3 -I $S/pq_repo_audit.py iac-clean --json --fail-on low); rc=$?
[ $rc -eq 0 ] && ok "clean Terraform + CloudFormation pass --fail-on low" || bad "clean IaC exit was $rc"
[ "$(grep -c '"PQ-IAC-PQ-POLICY"' <<<"$C")" -eq 5 ] && ok "all 5 hybrid PQ policies confirmed" || bad "PQ policy confirmations"
python3 -I test_misconfig.py >/dev/null 2>&1 && ok "misconfig unit tests" || bad "misconfig unit tests"
python3 -I test_iac.py >/dev/null 2>&1 && ok "IaC listener unit tests" || bad "IaC listener unit tests"
python3 -I test_probe_cors.py >/dev/null 2>&1 && ok "probe same-origin CORS tests" || bad "probe same-origin CORS tests"
M=$(python3 -I $S/pq_repo_audit.py misconfig --json)
for r in PQ-GROUPS-NO-HYBRID PQ-MLKEM-DISABLED PQ-TLS13-OFF PQ-DRAFT-NAME PQ-MLKEM-ALONE PQ-HYBRID-NOT-FIRST PQ-MLDSA-PUBLIC PQ-RUNTIME-OLD PQ-ORIGIN-LEG PQ-FALSE-CLAIM; do has "$M" "\"$r\"" "rule $r fires"; done
for f in nginx.conf openssl.cnf server.go; do
  python3 -I -c 'import json,sys; sys.exit(0 if any(x["rule"]=="PQ-GROUPS-NO-HYBRID" and x["file"]==sys.argv[1] for x in json.load(sys.stdin)["findings"]) else 1)' "$f" <<<"$M" && ok "PQ-GROUPS-NO-HYBRID fires on misconfig/$f" || bad "PQ-GROUPS-NO-HYBRID on misconfig/$f"
done
python3 -I $S/pq_repo_audit.py pq-clean --fail-on low >/dev/null; [ $? -eq 0 ] && ok "clean PQ config passes --fail-on low" || bad "clean PQ config"
has "$J" '"deadline"' "P-256 CA cert is a deadline finding"
grep -q 'EC PRIVATE KEY' <<<"$J" && bad "key material leaked into report" || ok "report never echoes key text"
python3 -I $S/pq_repo_audit.py "$T" --exclude site >/dev/null; [ $? -eq 0 ] && ok "clean dir exits 0" || bad "clean dir not 0"
mkdir "$T/prose"; printf 'ML-KEM (formerly CRYSTALS-Kyber) replaced Kyber.\nAs a last resort set `GODEBUG=tlsmlkem=0` for old peers.\n' > "$T/prose/README.md"
python3 -I $S/pq_repo_audit.py "$T/prose" >/dev/null; [ $? -eq 0 ] && ok "Kyber prose and GODEBUG tip in README exit 0 (default --fail-on)" || bad "prose README gave a high finding"
printf 'Chrome 131 removed X25519Kyber768Draft00.\nSet GODEBUG=tlsmlkem=0 as a last resort.\n' > "$T/prose/tls.mdx"
printf '{"a": "Remove X25519Kyber768Draft00 from your config"}\n' > "$T/prose/en.json"; mkdir "$T/prose/locales"; mv "$T/prose/en.json" "$T/prose/locales/en.json"
printf '/**\n * Older peers used X25519Kyber768Draft00.\n */\n' > "$T/prose/tls.js"
python3 -I $S/pq_repo_audit.py "$T/prose" >/dev/null; [ $? -eq 0 ] && ok "mdx, i18n json and JSDoc mentions exit 0" || bad "doc text gave a high finding"

mkdir "$T/ff"; printf 'a\x0cb\nssl_ecdh_curve X25519MLKEM768:prime256v1;\nkey: secp256r1\n' > "$T/ff/nginx.conf"
FF=$(python3 -I $S/pq_repo_audit.py "$T/ff" --json)
python3 -I -c 'import json,sys; f=[x for x in json.load(sys.stdin)["findings"] if x["rule"]=="PQ-P256-NAME"]; sys.exit(0 if [x["line"] for x in f]==[3] else 1)' <<<"$FF" && ok "form feed: exactly one PQ-P256-NAME, at line 3, none at line 2" || bad "form feed line split disagrees with audit (PQ-P256-NAME)"
cp -R $S "$T/s"; rm -rf "$T/s/__pycache__"
python3 -I "$T/s/pq_repo_audit.py" "$T/ff" >/dev/null 2>&1
[ ! -e "$T/s/__pycache__" ] && ok "audit writes no __pycache__ next to its scripts" || bad "audit wrote __pycache__ into the scripts dir"

[ -n "${SKIP_DOCKER:-}" ] && { exit $fail; }
echo "== 2. live probe through docker =="
docker compose up -d --build >/dev/null 2>&1 || { bad "docker compose up"; exit 1; }
for i in $(seq 1 40); do curl -fs localhost:8080/healthz >/dev/null && break; sleep 2; done
A=http://localhost:8080/api/pq-scan
O=$(python3 -I $S/pq_probe_check.py --api $A --host vuln.example.com --port 8443 --json); rc=$?
[ $rc -eq 3 ] && ok "weak host exits 3" || bad "weak host exit was $rc"
has "$O" '"diagnosis": "ok"' "API reachable and contract valid"
has "$O" '"p256_ca": true' "P-256 CA detected in served chain"
has "$O" '"tls_1_0_1_1": true' "TLS 1.0/1.1 accepted detected"
has "$O" '"static_rsa": true' "static RSA detected"
has "$O" '"grade": "[DF]"' "weak host graded D or F"
# the probe exits 2 when the API is unusable and 3 when the scanned host fails a gate, so check the status apart from the text (pipefail would fail every grep -q pipe)
want() { [ "$rc" -eq "$1" ] && [[ "$O" == *"$2"* ]] && ok "$3" || bad "$3 (exit $rc)"; }
O=$(python3 -I $S/pq_probe_check.py --api http://localhost:8080/nope --host vuln.example.com); rc=$?
want 2 'wrong-path' "wrong path diagnosed"
O=$(python3 -I $S/pq_probe_check.py --api http://localhost:1/api/pq-scan --host vuln.example.com); rc=$?
want 2 'unreachable' "closed port diagnosed"
O=$(python3 -I $S/pq_probe_check.py --api http://localhost:8080/healthz --host vuln.example.com); rc=$?
want 2 'not-json' "non-JSON diagnosed"
O=$(python3 -I $S/pq_probe_check.py --api $A --host not_a_host); rc=$?
want 2 'bad-request' "bad host rejected"
O=$(python3 -I $S/pq_probe_check.py --api $A --host vuln.example.com --port 8443 --origin http://localhost:8080); rc=$?
want 3 'same-origin, ok' "same-origin page not flagged for CORS"
O=$(python3 -I $S/pq_probe_check.py --api $A --host vuln.example.com --port 8443 --origin https://other.example); rc=$?
want 3 'BLOCKED' "cross-origin page without CORS flagged"
exit $fail
