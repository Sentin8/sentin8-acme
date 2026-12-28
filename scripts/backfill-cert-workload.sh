#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
# SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
# SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Acme
# SPDX-License-Identifier: Apache-2.0
#
# backfill-cert-workload.sh - one-time repair for certificate records that
# predate the ordering-workload binding (ACMT-1, live incident 2026-12-28).
#
# Every certificate record carries `workload`: reuse is scoped by it and
# `GET /acme/cert/{id}` requires the caller's `m2m-{workload}` certificate to
# equal it. Records minted before the binding existed have no `workload`, so
# they are neither reusable nor downloadable. The upstream relay and the
# renewal sweep now write the field; this script repairs the records already
# on disk.
#
# Attribution is EVIDENCE-ONLY, never a guess. The ordering workload is read
# from the order record that produced the certificate, or from the durable
# `sentin8:acme:order:created` outbox payload where the order record is gone.
# A hostname does NOT imply its workload: the ingress bridge and the owning
# service's own TLS identity are both entitled to the same name, and a wrong
# attribution would let the wrong workload download a private key. A record
# with no evidence is LEFT ALONE (the design's fail-closed empty binding: no
# workload matches it, the leaf serves its remaining validity, and the
# on-demand path mints a fresh bound one when a caller needs it).
#
# Idempotent: run it as often as you like; records that already carry a
# workload are skipped.
#
# Usage:
#   sentin8-acme/scripts/backfill-cert-workload.sh            # dry run
#   sentin8-acme/scripts/backfill-cert-workload.sh --apply    # write the field
#
# The leaf cache is not touched: a record is metadata in acme's store, and the
# served copy lives under SENTIN8_SECRETS_DIR/tls-certs/.
set -euo pipefail

APPLY=0
for arg in "$@"; do
    case "$arg" in
        --apply) APPLY=1 ;;
        -h|--help)
            sed -n '2,38p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "unknown argument: $arg (try --help)" >&2
            exit 2
            ;;
    esac
done

# Resolve the tree root from this script's location:
#   {tree}/sentin8/sentin8-acme/scripts/backfill-cert-workload.sh
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TREE_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

if [[ -f "$TREE_ROOT/.env" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$TREE_ROOT/.env"
    set +a
fi

ACME_BASE="${SENTIN8_ACME_DATA_DIR:-${SENTIN8_STATE_DIR:-/var/lib/sentin8}/tls}"
PQ_MODE="${SENTIN8_TLS_PQ_MODE:-exclusive}"
case "$PQ_MODE" in
    classical|hybrid|exclusive) ;;
    *) echo "ERROR: unknown SENTIN8_TLS_PQ_MODE '$PQ_MODE'" >&2; exit 1 ;;
esac
CERT_DIR="$ACME_BASE/$PQ_MODE/certificates"
ORDER_DIR="$ACME_BASE/$PQ_MODE/orders"

echo "certificate workload backfill (ACMT-1)"
echo "  pq mode      : $PQ_MODE"
echo "  cert store   : $CERT_DIR"
[[ "$APPLY" == "1" ]] && echo "  mode         : APPLY (metadata will be updated)" \
                    || echo "  mode         : DRY RUN (pass --apply to write)"

if [[ ! -d "$CERT_DIR" ]]; then
    echo "nothing to do - $CERT_DIR does not exist"
    exit 0
fi

python3 - "$CERT_DIR" "$ORDER_DIR" "$APPLY" <<'PY'
import json
import os
import sys

cert_dir, order_dir, apply = sys.argv[1], sys.argv[2], sys.argv[3] == "1"

# Evidence: certificate id -> ordering workload.
# 1. The order record that produced the certificate (the same field the relay
#    now stamps on the metadata).
evidence = {}
if os.path.isdir(order_dir):
    for name in os.listdir(order_dir):
        if not name.endswith(".json") or name.startswith("authz-"):
            continue
        try:
            doc = json.load(open(os.path.join(order_dir, name)))
        except Exception:
            continue
        order = doc.get("order", doc) if isinstance(doc, dict) else {}
        if not isinstance(order, dict):
            continue
        workload = order.get("workload") or ""
        certificate = order.get("certificate") or ""
        cert_id = certificate.rsplit("/", 1)[-1] if certificate else ""
        if cert_id and workload:
            evidence.setdefault(cert_id, workload)

# 2. The durable order event (bus outbox), for orders whose record file is gone.
#    Best-effort: a missing psql or unreachable database must not fail the run.
def outbox_evidence():
    out = {}
    try:
        import subprocess
        sql = (
            "select coalesce(payload->>'certificate','')||'|'||"
            "coalesce(payload->>'workload','') from acme.outbox "
            "where coalesce(payload->>'workload','') <> ''"
        )
        candidates = [["psql", "-Atc", sql]]
        dsn = os.environ.get("DATABASE_URL", "")
        if dsn:
            candidates.insert(0, ["psql", dsn, "-Atc", sql])
        for cmd in candidates:
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            except Exception:
                continue
            if res.returncode != 0:
                continue
            for line in res.stdout.splitlines():
                certificate, _, workload = line.partition("|")
                cert_id = certificate.rsplit("/", 1)[-1] if certificate else ""
                if cert_id and workload:
                    out.setdefault(cert_id, workload)
            return out
    except Exception:
        pass
    return out

for cert_id, workload in outbox_evidence().items():
    evidence.setdefault(cert_id, workload)

bound = 0
backfilled = []
unattributable = []

for name in sorted(os.listdir(cert_dir)):
    meta_path = os.path.join(cert_dir, name, "metadata.json")
    if not os.path.isfile(meta_path):
        continue
    try:
        meta = json.load(open(meta_path))
    except Exception:
        continue
    if meta.get("revoked"):
        continue
    if meta.get("workload"):
        bound += 1
        continue
    if meta.get("source") == "client-cert":
        # Client certificates have no ordering workload (they are minted for
        # a workload by name on the client-cert endpoint) - never a leaf.
        continue
    workload = evidence.get(name)
    if not workload:
        unattributable.append((name, meta.get("domain"), meta.get("source")))
        continue
    backfilled.append((name, meta.get("domain"), workload))
    if apply:
        meta["workload"] = workload
        tmp = meta_path + ".tmp"
        with open(tmp, "w") as fh:
            json.dump(meta, fh, separators=(",", ":"))
        os.replace(tmp, meta_path)

print(f"  already bound            : {bound}")
print(f"  attributable from evidence: {len(backfilled)}")
for cert_id, domain, workload in backfilled[:20]:
    print(f"    {cert_id} {domain} -> {workload}")
if len(backfilled) > 20:
    print(f"    ... and {len(backfilled) - 20} more")
print(f"  no evidence (left alone) : {len(unattributable)}")
for cert_id, domain, source in unattributable[:10]:
    print(f"    {cert_id} {domain} ({source})")
if len(unattributable) > 10:
    print(f"    ... and {len(unattributable) - 10} more")

if unattributable:
    print()
    print("Records with no evidence keep the empty binding (fail closed, design §4.0):")
    print("no workload matches them, their leaves serve their remaining validity, and the")
    print("on-demand path mints a fresh bound leaf when a caller needs one. The renewal")
    print("sweep skips them rather than re-issuing another unattributable leaf.")

if not apply and backfilled:
    print()
    print("(re-run with --apply to write the workload onto the attributable records)")
PY
