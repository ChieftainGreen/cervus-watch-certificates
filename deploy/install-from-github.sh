#!/usr/bin/env bash
# Установка CertWatch на Ubuntu 24.04 / 26.04 из GitHub.
#
#   sudo ./deploy/install-from-github.sh [--ref v1.0.0] [--port 8080]
#
# Скрипт идемпотентен: повторный запуск обновит код и не тронет конфигурацию.
set -euo pipefail

REPO_URL="${CERTWATCH_REPO:-https://github.com/example/certwatch.git}"
REF="${CERTWATCH_REF:-main}"
APP_DIR="/opt/certwatch"
CONFIG_DIR="/etc/certwatch"
LOG_DIR="/var/log/certwatch"
SERVICE_USER="certwatch"

PORT=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref) REF="$2"; shift 2 ;;
    --repo) REPO_URL="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    -h|--help) sed -n '2,6p' "$0"; exit 0 ;;
    *) echo "неизвестный параметр: $1" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "запустите через sudo" >&2
  exit 1
fi

echo "==> проверка версии Ubuntu"
source /etc/os-release
if [[ "${ID:-}" != "ubuntu" ]]; then
  echo "внимание: скрипт рассчитан на Ubuntu, обнаружено ${PRETTY_NAME:-неизвестно}" >&2
fi

echo "==> установка пакетов"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
# python3-venv нужен для venv, ca-certificates — для системного хранилища корней,
# git — для клонирования, curl — для проверки после установки.
apt-get install -y -qq python3 python3-venv python3-pip ca-certificates git curl

echo "==> пользователь сервиса"
if ! id "$SERVICE_USER" &>/dev/null; then
  useradd --system --no-create-home --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
  echo "    создан пользователь $SERVICE_USER"
else
  echo "    пользователь $SERVICE_USER уже существует"
fi

echo "==> код в $APP_DIR"
if [[ -d "$APP_DIR/.git" ]]; then
  git -C "$APP_DIR" fetch --quiet origin
  git -C "$APP_DIR" checkout --quiet "$REF"
  git -C "$APP_DIR" pull --quiet --ff-only origin "$REF" || true
else
  mkdir -p "$APP_DIR"
  git clone --quiet --branch "$REF" "$REPO_URL" "$APP_DIR"
fi

echo "==> виртуальное окружение"
if [[ ! -x "$APP_DIR/venv/bin/python" ]]; then
  python3 -m venv "$APP_DIR/venv"
fi
"$APP_DIR/venv/bin/python" -m pip install --quiet --upgrade pip
"$APP_DIR/venv/bin/python" -m pip install --quiet -r "$APP_DIR/requirements.txt"
echo "    установлено пакетов: $("$APP_DIR/venv/bin/python" -m pip list --format=freeze | wc -l)"

echo "==> каталоги"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$LOG_DIR"
install -d -o root -g "$SERVICE_USER" -m 0750 "$CONFIG_DIR"
if [[ ! -f "$CONFIG_DIR/certwatch.ini" ]]; then
  install -o root -g "$SERVICE_USER" -m 0640 "$APP_DIR/config/certwatch.ini" "$CONFIG_DIR/certwatch.ini"
  echo "    создан $CONFIG_DIR/certwatch.ini (проверьте [sites], [smtp] и [report])"
else
  echo "    $CONFIG_DIR/certwatch.ini уже есть — не трогаю"
fi
if [[ -n "$PORT" ]]; then
  sed -i "s/^port = .*/port = $PORT/" "$CONFIG_DIR/certwatch.ini"
fi

echo "==> systemd"
install -m 0644 "$APP_DIR/deploy/certwatch.service" /etc/systemd/system/certwatch.service
systemctl daemon-reload
systemctl enable --quiet certwatch.service
systemctl restart certwatch.service
sleep 3

echo "==> logrotate"
install -m 0644 "$APP_DIR/deploy/logrotate.certwatch" /etc/logrotate.d/certwatch

echo "==> проверка"
if systemctl is-active --quiet certwatch.service; then
  echo "    сервис запущен"
else
  echo "    ОШИБКА: сервис не запустился. Смотрите: journalctl -u certwatch -n 50" >&2
  exit 1
fi

LISTEN_PORT="$(sed -n 's/^port *= *\([0-9]\+\).*/\1/p' "$CONFIG_DIR/certwatch.ini" | head -1)"
LISTEN_PORT="${LISTEN_PORT:-8080}"
if curl -fsS --max-time 5 "http://127.0.0.1:${LISTEN_PORT}/" >/dev/null; then
  echo "    веб-интерфейс отвечает на порту ${LISTEN_PORT}"
else
  echo "    предупреждение: веб-интерфейс не ответил на порту ${LISTEN_PORT}" >&2
fi

cat <<EOF

Готово. Дальше:
  1. Отредактируйте список площадок и почту:
       sudo nano $CONFIG_DIR/certwatch.ini
  2. Примените изменения без остановки сервиса:
       sudo systemctl reload certwatch
  3. Откройте веб-интерфейс: http://$(hostname -I | awk '{print $1}'):${LISTEN_PORT}/
  4. Проверьте отправку письма вручную (отчёт уйдёт в 07:00, но можно и сразу):
       sudo -u $SERVICE_USER $APP_DIR/venv/bin/python -m certwatch --config $CONFIG_DIR/certwatch.ini --check-only
EOF
