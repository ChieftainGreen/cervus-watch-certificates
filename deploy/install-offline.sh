#!/usr/bin/env bash
# Установка CertWatch из локальных файлов (закрытый контур без интернета).
#
#   sudo ./deploy/install-offline.sh [--port 8080]
#
# Ожидает, что рядом лежит каталог wheels/ с зависимостями (см. как их собрать
# в README, раздел «Закрытый контур»). Ничего не скачивает из сети.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="/opt/certwatch"
CONFIG_DIR="/etc/certwatch"
LOG_DIR="/var/log/certwatch"
SERVICE_USER="certwatch"
PORT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --source) SRC_DIR="$2"; shift 2 ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) echo "неизвестный параметр: $1" >&2; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "запустите через sudo" >&2
  exit 1
fi

if [[ ! -d "$SRC_DIR/certwatch" ]]; then
  echo "не найден каталог исходников: $SRC_DIR/certwatch" >&2
  echo "запускайте скрипт из распакованного архива CertWatch" >&2
  exit 1
fi

echo "==> установка пакетов из локального репозитория"
export DEBIAN_FRONTEND=noninteractive
# В закрытом контуре python3-venv может быть уже установлен; apt-get не должен
# ходить в сеть (используем только кэш, если он есть).
if ! dpkg -s python3-venv &>/dev/null; then
  echo "    python3-venv не установлен — пробую локальный кэш apt"
  apt-get install -y -qq --no-download python3-venv || {
    echo "ОШИБКА: python3-venv отсутствует. Установите его из локального зеркала." >&2
    exit 1
  }
fi

echo "==> пользователь сервиса"
if ! id "$SERVICE_USER" &>/dev/null; then
  useradd --system --no-create-home --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SERVICE_USER"
fi

echo "==> копирование файлов в $APP_DIR"
install -d -m 0755 "$APP_DIR"
rm -rf "$APP_DIR/certwatch" "$APP_DIR/deploy" "$APP_DIR/config" "$APP_DIR/tools"
cp -r "$SRC_DIR/certwatch" "$APP_DIR/certwatch"
cp -r "$SRC_DIR/deploy" "$APP_DIR/deploy"
cp -r "$SRC_DIR/config" "$APP_DIR/config"
[[ -d "$SRC_DIR/tools" ]] && cp -r "$SRC_DIR/tools" "$APP_DIR/tools"
for name in requirements.txt pyproject.toml README.md LICENSE; do
  [[ -f "$SRC_DIR/$name" ]] && cp "$SRC_DIR/$name" "$APP_DIR/$name"
done
chown -R root:root "$APP_DIR"
find "$APP_DIR" -type d -exec chmod 0755 {} +

echo "==> виртуальное окружение (без сети)"
if [[ ! -x "$APP_DIR/venv/bin/python" ]]; then
  python3 -m venv "$APP_DIR/venv"
fi
if [[ -d "$SRC_DIR/wheels" ]]; then
  "$APP_DIR/venv/bin/python" -m pip install --quiet --no-index --find-links "$SRC_DIR/wheels" \
      -r "$APP_DIR/requirements.txt"
else
  echo "    каталог wheels/ не найден — пробую установить из системного кэша pip"
  "$APP_DIR/venv/bin/python" -m pip install --quiet --no-index -r "$APP_DIR/requirements.txt" || {
    echo "ОШИБКА: нет wheels/. Соберите их на машине с интернетом:" >&2
    echo "  pip download -r requirements.txt -d wheels/" >&2
    exit 1
  }
fi

echo "==> каталоги и конфигурация"
install -d -o "$SERVICE_USER" -g "$SERVICE_USER" -m 0755 "$LOG_DIR"
install -d -o root -g "$SERVICE_USER" -m 0750 "$CONFIG_DIR"
if [[ ! -f "$CONFIG_DIR/certwatch.ini" ]]; then
  install -o root -g "$SERVICE_USER" -m 0640 "$APP_DIR/config/certwatch.ini" "$CONFIG_DIR/certwatch.ini"
  echo "    создан $CONFIG_DIR/certwatch.ini — отредактируйте его"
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
curl -fsS --max-time 5 "http://127.0.0.1:${LISTEN_PORT}/" >/dev/null \
  && echo "    веб-интерфейс отвечает на порту ${LISTEN_PORT}" \
  || echo "    предупреждение: веб-интерфейс не ответил на порту ${LISTEN_PORT}" >&2

cat <<EOF

Готово (закрытый контур). Дальше:
  1. sudo nano $CONFIG_DIR/certwatch.ini
  2. sudo systemctl reload certwatch
  3. Веб-интерфейс: http://$(hostname -I | awk '{print $1}'):${LISTEN_PORT}/
EOF
