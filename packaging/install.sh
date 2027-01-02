#!/usr/bin/env sh
set -eu

APP_NAME="msf"
PREFIX="/usr/local"
DEFAULT_DATA_DIR="/opt/msf"
DATA_DIR="$DEFAULT_DATA_DIR"
HOST="0.0.0.0"
PORT="7777"
SERVICE_NAME="msf"
START_SERVICE="1"

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Options:
  --prefix PATH        Install binary under PATH/bin (default: /usr/local)
  --data-dir PATH      msf data directory (default: /opt/msf)
  --host HOST          HTTP listen host (default: 0.0.0.0)
  --port PORT          HTTP listen port (default: 7777)
  --service-name NAME  systemd service name (default: msf)
  --no-start           Install and enable the service, but do not start it
  -h, --help           Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --prefix)
      PREFIX="${2:?missing value for --prefix}"
      shift 2
      ;;
    --data-dir)
      DATA_DIR="${2:?missing value for --data-dir}"
      shift 2
      ;;
    --host)
      HOST="${2:?missing value for --host}"
      shift 2
      ;;
    --port)
      PORT="${2:?missing value for --port}"
      shift 2
      ;;
    --service-name)
      SERVICE_NAME="${2:?missing value for --service-name}"
      shift 2
      ;;
    --no-start)
      START_SERVICE="0"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [ "$(id -u)" -ne 0 ]; then
  echo "install.sh must be run as root" >&2
  exit 1
fi

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN_SRC="$SCRIPT_DIR/$APP_NAME"
if [ ! -f "$BIN_SRC" ]; then
  echo "missing bundled binary: $BIN_SRC" >&2
  exit 1
fi

BIN_DIR="$PREFIX/bin"
BIN_DEST="$BIN_DIR/$APP_NAME"
SYSTEMD_UNIT_DIR="${MSF_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
SYSTEMD_RUN_DIR="${MSF_SYSTEMD_RUN_DIR:-/run/systemd/system}"
SERVICE_PATH="$SYSTEMD_UNIT_DIR/$SERVICE_NAME.service"

mkdir -p "$BIN_DIR" "$DATA_DIR"
BIN_TMP="$BIN_DIR/.${APP_NAME}.new.$$"
BIN_BAK="$BIN_DIR/.${APP_NAME}.prev.$$"
UNIT_TMP="$SYSTEMD_UNIT_DIR/.${SERVICE_NAME}.service.new.$$"
UNIT_BAK="$SYSTEMD_UNIT_DIR/.${SERVICE_NAME}.service.prev.$$"
USE_SYSTEMD="0"
HAD_BIN="0"
HAD_UNIT="0"
WAS_ENABLED="0"
WAS_ACTIVE="0"
ROLLBACK_NEEDED="0"

cleanup_install_tmp() {
  rc="$?"
  rm -f "$BIN_TMP" "$UNIT_TMP"
  if [ "$ROLLBACK_NEEDED" = "1" ]; then
    rb_err="0"
    if [ "$HAD_BIN" = "1" ]; then
      if [ -f "$BIN_BAK" ] || [ -L "$BIN_BAK" ]; then
        mv -f "$BIN_BAK" "$BIN_DEST" || rb_err="1"
      else
        rb_err="1"
      fi
    else
      rm -f "$BIN_DEST" || rb_err="1"
    fi
    if [ "$USE_SYSTEMD" = "1" ]; then
      if [ "$HAD_UNIT" = "1" ]; then
        if [ -f "$UNIT_BAK" ] || [ -L "$UNIT_BAK" ]; then
          mv -f "$UNIT_BAK" "$SERVICE_PATH" || rb_err="1"
        else
          rb_err="1"
        fi
      else
        rm -f "$SERVICE_PATH" || rb_err="1"
      fi
      systemctl daemon-reload >/dev/null 2>&1 || rb_err="1"
      if [ "$WAS_ENABLED" = "1" ]; then
        systemctl enable "$SERVICE_NAME" >/dev/null 2>&1 || rb_err="1"
      else
        systemctl disable "$SERVICE_NAME" >/dev/null 2>&1 || true
      fi
      if [ "$WAS_ACTIVE" = "1" ]; then
        systemctl restart "$SERVICE_NAME" >/dev/null 2>&1 || rb_err="1"
      else
        systemctl stop "$SERVICE_NAME" >/dev/null 2>&1 || true
      fi
    fi
    if [ "$rb_err" = "1" ]; then
      echo "install rollback encountered errors; check backups: $BIN_BAK $UNIT_BAK" >&2
    fi
  else
    rm -f "$BIN_BAK" "$UNIT_BAK"
  fi
  exit "$rc"
}
trap cleanup_install_tmp EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

install -m 0755 "$BIN_SRC" "$BIN_TMP"
"$BIN_TMP" version >/dev/null

if command -v systemctl >/dev/null 2>&1 && [ -d "$SYSTEMD_RUN_DIR" ]; then
  USE_SYSTEMD="1"
  if systemctl is-enabled "$SERVICE_NAME" >/dev/null 2>&1; then
    WAS_ENABLED="1"
  fi
  if systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
    WAS_ACTIVE="1"
  fi
  if [ "$START_SERVICE" = "0" ] && [ "$WAS_ACTIVE" = "1" ]; then
    echo "error: service $SERVICE_NAME is currently active; stop it first or omit --no-start so live database migration is never executed alongside a running daemon" >&2
    exit 1
  fi
  # Validate database and layout migration against an isolated snapshot BEFORE
  # touching or stopping any live service so rejected migrations leave the
  # running PID, unit, and executable untouched.
  "$BIN_TMP" migrate --config "$DATA_DIR" --dry-run
  # Stage the unit file before replacing the binary so unwritable unit dirs fail fast.
  cat > "$UNIT_TMP" <<EOF
[Unit]
Description=msf service
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=60
StartLimitBurst=5

[Service]
Type=simple
KillMode=mixed
User=root
WorkingDirectory=$DATA_DIR
Environment=PATH=/usr/sbin:/sbin:/usr/bin:/bin
Environment=MSF_DATA_DIR=$DATA_DIR
ExecStart="$BIN_DEST" serve --config "$DATA_DIR" --host $HOST --port $PORT
# Strip only msf-owned nftables and exact table-100 policy rule priorities on
# every stop path (incl. crash/SIGKILL) so traffic falls back to direct without
# deleting third-party policy rules.
ExecStopPost=-/bin/sh -c 'if [ -x "$BIN_DEST" ]; then "$BIN_DEST" network-cleanup --config "$DATA_DIR"; else nft delete table inet msf 2>/dev/null || true; for p in \$(ip -N rule show 2>/dev/null | awk "\$2==\\"from\\"&&\$3==\\"all\\"&&\$4==\\"fwmark\\"&&(\$5==\\"0x1\\"||\$5==\\"1\\")&&(\$6==\\"lookup\\"||\$6==\\"table\\")&&\$7==\\"100\\"{sub(/:$/ ,\\"\\",\$1);print \$1}"); do ip rule del pref "\$p" 2>/dev/null || true; done; for p in \$(ip -6 -N rule show 2>/dev/null | awk "\$2==\\"from\\"&&\$3==\\"all\\"&&\$4==\\"fwmark\\"&&(\$5==\\"0x1\\"||\$5==\\"1\\")&&(\$6==\\"lookup\\"||\$6==\\"table\\")&&\$7==\\"100\\"{sub(/:$/ ,\\"\\",\$1);print \$1}"); do ip -6 rule del pref "\$p" 2>/dev/null || true; done; ip route del local 0.0.0.0/0 dev lo table 100 2>/dev/null || true; ip -6 route del local ::/0 dev lo table 100 2>/dev/null || true; fi'
Restart=on-failure
RestartSec=2
TimeoutStopSec=30
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
  chmod 0644 "$UNIT_TMP"
  if [ -e "$SERVICE_PATH" ] || [ -L "$SERVICE_PATH" ]; then
    cp -p "$SERVICE_PATH" "$UNIT_BAK"
    HAD_UNIT="1"
  fi
fi

if [ "$USE_SYSTEMD" != "1" ]; then
  # Keep the installed executable available if the candidate cannot migrate.
  "$BIN_TMP" migrate --config "$DATA_DIR"
fi

if [ -e "$BIN_DEST" ] || [ -L "$BIN_DEST" ]; then
  cp -p "$BIN_DEST" "$BIN_BAK"
  HAD_BIN="1"
fi

if [ "$USE_SYSTEMD" = "1" ] && [ "$WAS_ACTIVE" = "1" ]; then
  # Stop the old daemon and verify it actually exited BEFORE mutating the live
  # SQLite database or replacing the installed executable.
  if ! systemctl stop "$SERVICE_NAME"; then
    echo "error: failed to stop active service $SERVICE_NAME before upgrade; aborting without modifying live database or binary" >&2
    exit 1
  fi
  stop_pid="$(systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || true)"
  if [ -n "$stop_pid" ] && [ "$stop_pid" != "0" ]; then
    echo "error: service $SERVICE_NAME still has active MainPID=$stop_pid after stop; aborting upgrade" >&2
    exit 1
  fi
  if systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
    echo "error: service $SERVICE_NAME is still active after stop; aborting upgrade" >&2
    exit 1
  fi
fi

ROLLBACK_NEEDED="1"
if [ "$USE_SYSTEMD" = "1" ]; then
  "$BIN_TMP" migrate --config "$DATA_DIR"
fi
mv -f "$BIN_TMP" "$BIN_DEST"

if [ "$USE_SYSTEMD" = "1" ]; then
  mv -f "$UNIT_TMP" "$SERVICE_PATH"
  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME" >/dev/null
  if [ "$START_SERVICE" = "1" ]; then
    systemctl restart "$SERVICE_NAME"
    if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
      echo "error: service $SERVICE_NAME is not active after restart; rolling back" >&2
      exit 1
    fi
    if command -v sleep >/dev/null 2>&1; then
      init_pid="$(systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || true)"
      checks=0
      while [ "$checks" -lt 8 ]; do
        sleep 0.25
        if ! systemctl is-active "$SERVICE_NAME" >/dev/null 2>&1; then
          echo "error: service $SERVICE_NAME exited during startup readiness window; rolling back" >&2
          exit 1
        fi
        cur_pid="$(systemctl show -p MainPID --value "$SERVICE_NAME" 2>/dev/null || true)"
        nrestarts="$(systemctl show -p NRestarts --value "$SERVICE_NAME" 2>/dev/null || true)"
        if [ -n "$init_pid" ] && [ "$init_pid" != "0" ] && [ -n "$cur_pid" ] && [ "$cur_pid" != "$init_pid" ]; then
          echo "error: service $SERVICE_NAME restarted during startup readiness window; rolling back" >&2
          exit 1
        fi
        if [ -n "$nrestarts" ] && [ "$nrestarts" != "0" ]; then
          echo "error: service $SERVICE_NAME crashed during startup readiness window (NRestarts=$nrestarts); rolling back" >&2
          exit 1
        fi
        checks=$((checks + 1))
      done
    fi
  fi
  ROLLBACK_NEEDED="0"
  rm -f "$BIN_BAK" "$UNIT_BAK"
  echo "installed $APP_NAME to $BIN_DEST"
  echo "data directory: $DATA_DIR"
  echo "service: $SERVICE_NAME"
  echo "web UI: http://$(hostname -I 2>/dev/null | awk '{print $1}'):$PORT"
else
  ROLLBACK_NEEDED="0"
  rm -f "$BIN_BAK" "$UNIT_BAK"
  echo "installed $APP_NAME to $BIN_DEST"
  echo "systemd was not detected; start manually:"
  echo "  $BIN_DEST serve --config $DATA_DIR --host $HOST --port $PORT"
fi
