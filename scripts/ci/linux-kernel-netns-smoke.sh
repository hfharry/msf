#!/usr/bin/env bash
set -euo pipefail

# Zero-intrusion Linux kernel netns + OverlayFS /etc smoke test for MSF.
# Exercises:
#   1. All 4 renderNFT combinations (EnableIPv6 x ChinaUDPBypass, including 7,546
#      embedded CN CIDRs) against real kernel nf_tables + table 100 policy routes.
#   2. Third-party nft table (inet third_party) and ip rule pref 15000/15001
#      preservation during apply and msf network-cleanup.
#   3. Regular-file and symlink /etc/resolv.conf + kernel sysctl restoration via
#      msf network-cleanup.
#   4. msf doctor --json structured report output.
#   5. Isolated install.sh / uninstall.sh lifecycle with synthetic systemctl shim.

BIN="${1:-dist/msf-linux-amd64}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"

if [[ ! -x "$BIN" ]]; then
  echo "error: executable msf binary not found at $BIN" >&2
  exit 1
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "error: linux-kernel-netns-smoke.sh requires Linux" >&2
  exit 1
fi
if [[ "$(id -u)" -ne 0 ]]; then
  echo "error: linux-kernel-netns-smoke.sh requires root (run with sudo)" >&2
  exit 1
fi

for cmd in unshare nft ip sysctl curl python3; do
  command -v "$cmd" >/dev/null 2>&1 || { echo "error: missing required command: $cmd" >&2; exit 1; }
done

WORK="$(mktemp -d)"
cleanup_host() {
  rm -rf "$WORK"
}
trap cleanup_host EXIT

echo "=== [1/2] Kernel netns + OverlayFS /etc: 4x nftables combos, doctor --json, DNS & sysctl restore ==="
unshare --mount --net --propagation private bash -s "$BIN" "$WORK" <<'NS_EOF'
set -euo pipefail
BIN="$1"
WORK="$2"

mkdir -p "$WORK/etc-up" "$WORK/etc-work" "$WORK/data" "$WORK/stub"
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$WORK/etc-up,workdir=$WORK/etc-work" /etc
rm -f /etc/resolv.conf
printf 'nameserver 9.9.9.9\n' > /etc/resolv.conf

ip link set lo up
ip link add eth0 type dummy
ip link set eth0 up
ip addr add 192.168.50.1/24 dev eth0
ip -6 addr add fd00:50::1/64 dev eth0

sysctl -w net.ipv4.ip_forward=0 >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=1 >/dev/null
sysctl -w net.ipv4.conf.eth0.rp_filter=1 >/dev/null
sysctl -w net.ipv6.conf.all.forwarding=0 >/dev/null
sysctl -w net.ipv6.conf.eth0.accept_ra=1 >/dev/null

nft -f - <<'NFT3'
table inet third_party {
  chain input {
    type filter hook input priority 0; policy accept;
  }
}
NFT3
ip rule add pref 15000 fwmark 0x22 lookup 200
ip -6 rule add pref 15001 fwmark 0x22 lookup 200

"$BIN" serve --host 127.0.0.1 --port 18815 --config "$WORK/data" >"$WORK/msf.log" 2>&1 &
MSF_PID=$!
trap 'kill "$MSF_PID" 2>/dev/null || true; wait "$MSF_PID" 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  if curl -sf http://127.0.0.1:18815/api/v1/version >/dev/null 2>&1; then break; fi
  sleep 0.1
done
curl -sf http://127.0.0.1:18815/api/v1/version >/dev/null

python3 - "$WORK/data" <<'PY'
import json, subprocess, sys, urllib.request, urllib.error

DATA_DIR = sys.argv[1]
BASE = "http://127.0.0.1:18815"

def req(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=20) as resp:
            raw = resp.read().decode()
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

st, ver = req("GET", "/api/v1/version")
assert st == 200 and ver.get("data", {}).get("boot_id"), f"missing boot_id in version: {st} {ver}"
assert ver.get("data", {}).get("github_repo"), f"missing github_repo in version: {ver}"

st, res = req("POST", "/api/v1/setup/initialize", {
    "username": "admin",
    "password": "AdminPassword123!",
    "selected_interface": "eth0",
    "linux_proxy_mode": "nftables",
    "enable_ipv6": True,
    "auto_set_dns": True,
    "mihomo_proxies": "proxies:\n  - name: smoke-node\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\n"
})
assert st == 200, f"setup/initialize failed: {st} {res}"

st, login = req("POST", "/api/v1/auth/login", {"username": "admin", "password": "AdminPassword123!"})
assert st == 200 and login.get("token"), f"login failed: {st} {login}"
token = login["token"]

for v6, bypass in [(True, False), (True, True), (False, False), (False, True)]:
    st, upd = req("PUT", "/api/v1/settings/structured", {
        "settings": {"network.china_udp_bypass": "true" if bypass else "false"},
        "mosdns": {"enable_ipv6": v6},
        "network": {"selected_interface": "eth0", "linux_proxy_mode": "nftables"},
    }, token=token)
    assert st == 200 and upd.get("success") is True, f"PUT structured ({v6},{bypass}) failed: {st} {upd}"

    st, ap = req("POST", "/api/v1/netlink/nftables/apply", None, token=token)
    assert st == 200 and ap.get("success") is True, f"nft apply ({v6},{bypass}) failed: {st} {ap}"

    nft_out = subprocess.check_output(["nft", "list", "table", "inet", "msf"], text=True)
    assert "meta mark 0x000000ff return" in nft_out
    assert "chain mangle-forward" in nft_out
    assert "maxseg size set rt mtu" in nft_out
    assert "tproxy ip to :7896" in nft_out
    assert "tproxy to :7896" in nft_out
    if not v6:
        assert "ip6 " not in nft_out
        assert "meta nfproto ipv4" in nft_out
    if bypass:
        el4 = subprocess.check_output(["nft", "list", "set", "inet", "msf", "china_udp_ipv4"], text=True)
        assert el4.count(",") > 3000, f"china_udp_ipv4 too small ({el4.count(',')})"
        if v6:
            el6 = subprocess.check_output(["nft", "list", "set", "inet", "msf", "china_udp_ipv6"], text=True)
            assert el6.count(",") > 1000, f"china_udp_ipv6 too small ({el6.count(',')})"
    else:
        assert "set china_udp_ipv4" not in nft_out

    st, ns = req("GET", "/api/v1/netlink/nftables/status", token=token)
    data = ns.get("data", {})
    assert st == 200 and data.get("table_loaded") is True and data.get("rule_loaded") is True and data.get("route_loaded") is True
    if v6:
        assert data.get("rule6_loaded") is True and data.get("route6_loaded") is True

    subprocess.check_call(["nft", "list", "table", "inet", "third_party"], stdout=subprocess.DEVNULL)
    assert "15000:" in subprocess.check_output(["ip", "-N", "rule", "show"], text=True)
    assert "15001:" in subprocess.check_output(["ip", "-6", "-N", "rule", "show"], text=True)
    print(f"netns combo (v6={v6}, bypass={bypass}) PASS")

# Dual-core compile preview & strict fail-closed preflight + stopped-runtime switch to Sing-Box
import os
st, prev = req("POST", "/api/v1/singbox/compile-preview", {}, token=token)
assert st == 200 and prev.get("data", {}).get("report", {}).get("compiled_groups", 0) >= 10, f"compile-preview failed: {st} {prev}"

sb_bin = os.path.join(DATA_DIR, "data", "binaries", "singbox", "sing-box")
mh_bin = os.path.join(DATA_DIR, "data", "binaries", "mihomo", "mihomo")
for bpath in (sb_bin, mh_bin):
    os.makedirs(os.path.dirname(bpath), exist_ok=True)
    with open(bpath, "w") as f:
        f.write("#!/bin/sh\nexit 0\n")
    os.chmod(bpath, 0o755)
st, _ = req("POST", "/api/v1/network/runtime/stop", {}, token=token)
# In isolated netns (no internet), template rule-sets are unreachable -> strict preflight MUST reject with 400.
st_blocked, sw_blocked = req("POST", "/api/v1/proxy/core/switch", {"target": "singbox", "auto_install": False}, token=token)
assert st_blocked == 400, f"expected 400 strict preflight rejection when rule-sets unreachable offline, got {st_blocked} {sw_blocked}"
# Seed a self-contained Mihomo YAML and verify offline switch to singbox succeeds.
mihomo_cfg = os.path.join(DATA_DIR, "configs", "mihomo", "config.yaml")
with open(mihomo_cfg, "w") as f:
    f.write("mixed-port: 7892\nmode: rule\nrules:\n  - MATCH,DIRECT\n")
st, sw = req("POST", "/api/v1/proxy/core/switch", {"target": "singbox", "auto_install": False}, token=token)
assert st == 200 and sw.get("data", {}).get("active_core") == "singbox", f"switch to singbox failed: {st} {sw}"
rt_path = os.path.join(DATA_DIR, "configs", "singbox", "config.runtime.json")
with open(rt_path) as f:
    rt_doc = json.load(f)
assert rt_doc.get("route", {}).get("default_mark") == 255, f"expected default_mark=255 in {rt_path}"
print("dual-core compile-preview + strict preflight + singbox switch PASS")
PY

# Verify msf doctor --json outputs valid structured report with proxy_core=singbox
DOC_JSON="$("$BIN" doctor --config "$WORK/data" --json || true)"
python3 - "$DOC_JSON" <<'PY'
import json, sys
report = json.loads(sys.argv[1])
assert report.get("proxy_mode") == "nftables", report
assert report.get("proxy_core") == "singbox", report
checks = {c["id"]: c["status"] for c in report.get("checks", [])}
assert checks.get("dir.configs_singbox") == "ok", checks
assert isinstance(report.get("checks"), list) and len(report["checks"]) >= 6, report
print(f"msf doctor --json PASS (proxy_core={report.get('proxy_core')}, checks={len(report['checks'])}, ok={report.get('ok')})")
PY

# Switch back to mihomo before cleanup assertions
python3 - <<'PY'
import json, urllib.request
BASE = "http://127.0.0.1:18815"
r = urllib.request.Request(BASE + "/api/v1/auth/login", data=json.dumps({"username":"admin","password":"AdminPassword123!"}).encode(), headers={"Content-Type":"application/json"}, method="POST")
tok = json.loads(urllib.request.urlopen(r, timeout=10).read().decode())["token"]
sw = urllib.request.Request(BASE + "/api/v1/proxy/core/switch", data=json.dumps({"target":"mihomo","auto_install":False}).encode(), headers={"Content-Type":"application/json","Authorization":"Bearer "+tok}, method="POST")
res = json.loads(urllib.request.urlopen(sw, timeout=10).read().decode())
assert res.get("data", {}).get("active_core") == "mihomo", res
print("dual-core switch back to mihomo PASS")
PY

kill "$MSF_PID"
wait "$MSF_PID" 2>/dev/null || true
trap - EXIT

# Regular-file /etc/resolv.conf + sysctl restoration test
mkdir -p "$WORK/data/data"
cat > "$WORK/data/data/linux-resolv-backup.json" <<'RES'
{"was_symlink":false,"content":"nameserver 9.9.9.9\n","mode":420,"captured_at":"2027-01-01T00:00:00Z"}
RES
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
cat > "$WORK/data/data/linux-sysctl-backup.json" <<'SYS'
{"version":1,"values":{"net/ipv4/ip_forward":"0","net/ipv4/conf/all/rp_filter":"1","net/ipv4/conf/eth0/rp_filter":"1","net/ipv6/conf/all/forwarding":"0","net/ipv6/conf/eth0/accept_ra":"1"},"captured_at":"2027-01-01T00:00:00Z"}
SYS
sysctl -w net.ipv4.ip_forward=1 >/dev/null
sysctl -w net.ipv4.conf.all.rp_filter=2 >/dev/null
sysctl -w net.ipv4.conf.eth0.rp_filter=2 >/dev/null
sysctl -w net.ipv6.conf.eth0.accept_ra=2 >/dev/null
sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null

"$BIN" network-cleanup --config "$WORK/data"
! nft list table inet msf >/dev/null 2>&1
nft list table inet third_party >/dev/null
ip -N rule show | grep -q '^15000:'
ip -6 -N rule show | grep -q '^15001:'
! ip -N rule show | grep -q 'lookup 100'
! ip -6 -N rule show | grep -q 'lookup 100'
grep -qx 'nameserver 9.9.9.9' /etc/resolv.conf
test "$(sysctl -n net.ipv4.ip_forward)" = "0"
test "$(sysctl -n net.ipv4.conf.all.rp_filter)" = "1"
test "$(sysctl -n net.ipv4.conf.eth0.rp_filter)" = "1"
test "$(sysctl -n net.ipv6.conf.all.forwarding)" = "0"
test "$(sysctl -n net.ipv6.conf.eth0.accept_ra)" = "1"

# Symlink /etc/resolv.conf (systemd-resolved style) restoration test
printf 'nameserver 127.0.0.53\n' > "$WORK/stub/stub-resolv.conf"
cat > "$WORK/data/data/linux-resolv-backup.json" <<RES
{"was_symlink":true,"target":"$WORK/stub/stub-resolv.conf","captured_at":"2027-01-01T00:00:00Z"}
RES
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
"$BIN" network-cleanup --config "$WORK/data"
test -L /etc/resolv.conf
test "$(readlink /etc/resolv.conf)" = "$WORK/stub/stub-resolv.conf"
echo "netns regular + symlink /etc/resolv.conf & sysctl restore PASS"
NS_EOF

echo "=== [2/2] Isolated install.sh / uninstall.sh lifecycle with synthetic systemctl shim ==="
unshare --mount --propagation private bash -s "$BIN" "$REPO_ROOT" "$WORK" <<'INST_EOF'
set -euo pipefail
BIN="$1"
REPO_ROOT="$2"
WORK="$3"

mkdir -p "$WORK/inst-etc-up" "$WORK/inst-etc-work" "$WORK/bundle/packaging/systemd" "$WORK/shim" "$WORK/prefix" "$WORK/inst-data"
mount -t overlay overlay -o "lowerdir=/etc,upperdir=$WORK/inst-etc-up,workdir=$WORK/inst-etc-work" /etc
rm -f /etc/resolv.conf
printf 'nameserver 8.8.4.4\n' > /etc/resolv.conf

cp "$BIN" "$WORK/bundle/msf"
cp "$REPO_ROOT/packaging/install.sh" "$WORK/bundle/install.sh"
cp "$REPO_ROOT/packaging/uninstall.sh" "$WORK/bundle/uninstall.sh"
cp "$REPO_ROOT/packaging/systemd/msf.service" "$WORK/bundle/packaging/systemd/msf.service"
chmod +x "$WORK/bundle/msf" "$WORK/bundle/install.sh" "$WORK/bundle/uninstall.sh"

cat > "$WORK/shim/systemctl" <<'SHIM'
#!/bin/sh
STATE_DIR="${MSF_SHIM_STATE:?}"
cmd="${1:-}"
shift || true
case "$cmd" in
  daemon-reload|enable|disable)
    exit 0
    ;;
  start|restart)
    svc="$1"
    echo active > "$STATE_DIR/$svc.state"
    echo 12345 > "$STATE_DIR/$svc.pid"
    echo 0 > "$STATE_DIR/$svc.restarts"
    exit 0
    ;;
  stop)
    svc="$1"
    echo inactive > "$STATE_DIR/$svc.state"
    echo 0 > "$STATE_DIR/$svc.pid"
    exit 0
    ;;
  is-active)
    if [ "${1:-}" = "--quiet" ]; then shift; fi
    svc="$1"
    st="$(cat "$STATE_DIR/$svc.state" 2>/dev/null || echo inactive)"
    [ "$st" = "active" ]
    ;;
  show)
    prop=""
    svc=""
    while [ $# -gt 0 ]; do
      case "$1" in
        -p) prop="$2"; shift 2 ;;
        --value) shift ;;
        *) svc="$1"; shift ;;
      esac
    done
    case "$prop" in
      MainPID) cat "$STATE_DIR/$svc.pid" 2>/dev/null || echo 0 ;;
      NRestarts) cat "$STATE_DIR/$svc.restarts" 2>/dev/null || echo 0 ;;
      ActiveState) cat "$STATE_DIR/$svc.state" 2>/dev/null || echo inactive ;;
      *) echo "" ;;
    esac
    ;;
  *)
    exit 0
    ;;
esac
SHIM
chmod +x "$WORK/shim/systemctl"
mkdir -p "$WORK/shim-state"
export MSF_SHIM_STATE="$WORK/shim-state"
export PATH="$WORK/shim:$PATH"

cd "$WORK/bundle"
sh ./install.sh --prefix "$WORK/prefix" --data-dir "$WORK/inst-data" --host 127.0.0.1 --port 18816 --service-name msf-ci-smoke
grep -q '^KillMode=mixed$' /etc/systemd/system/msf-ci-smoke.service
grep -q '^StartLimitIntervalSec=60$' /etc/systemd/system/msf-ci-smoke.service

# Seed resolv backup before purge uninstall to verify DNS restoration on uninstall
mkdir -p "$WORK/inst-data/data"
cat > "$WORK/inst-data/data/linux-resolv-backup.json" <<'RES'
{"was_symlink":false,"content":"nameserver 8.8.4.4\n","mode":420,"captured_at":"2027-01-01T00:00:00Z"}
RES
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf

sh ./uninstall.sh --prefix "$WORK/prefix" --data-dir "$WORK/inst-data" --service-name msf-ci-smoke --purge --yes
test ! -d "$WORK/inst-data"
test ! -f /etc/systemd/system/msf-ci-smoke.service
grep -qx 'nameserver 8.8.4.4' /etc/resolv.conf
echo "install.sh / uninstall.sh --purge DNS restore PASS"
INST_EOF

echo "ALL linux-kernel-netns-smoke checks PASSED!"
