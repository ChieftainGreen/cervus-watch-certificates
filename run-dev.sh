#!/usr/bin/env bash
# Локальный запуск CertWatch для разработки/демонстрации.
#
#   ./run-dev.sh                 # конфигурация config/certwatch.ini (копия в .cache)
#   ./run-dev.sh --port 8080     # свой порт
#   ./run-dev.sh --config my.ini # своя конфигурация
#
# Не требует root: журнал и почтовый «ящик» пишутся в .cache/.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

PYTHON=".venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  echo "виртуальное окружение не найдено. Создайте его:" >&2
  echo "  python3 -m venv .venv" >&2
  echo "  .venv/bin/python -m pip install -r requirements.txt" >&2
  exit 1
fi

mkdir -p .cache/logs .cache/mail/new

PORT="8081"
CONFIG=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --config) CONFIG="$2"; shift 2 ;;
    -h|--help) sed -n '2,7p' "$0"; exit 0 ;;
    *) echo "неизвестный параметр: $1" >&2; exit 2 ;;
  esac
done

if [[ -z "$CONFIG" ]]; then
  CONFIG=".cache/dev.ini"
  # Рабочая копия с путями внутри проекта: ничего не пишем в /var/log.
  # Адрес прослушивания берём из исходного конфига, а не навязываем 0.0.0.0:
  # иначе «host = 127.0.0.1» молча игнорировался при разработке.
  sed -e "s|file = /var/log/certwatch/certwatch.log|file = .cache/logs/certwatch.log|" \
      -e "s|^port = .*|port = ${PORT}|" \
      config/certwatch.ini > "$CONFIG"
fi

# Отладочный SMTP-приёмник: письма в .cache/mail/new/*.eml
if ! timeout 1 bash -c "</dev/tcp/127.0.0.1/1025" 2>/dev/null; then
  echo "==> запускаю отладочный SMTP-приёмник на порту 1025"
  "$PYTHON" tools/smtp_sink.py --port 1025 --dir .cache/mail > .cache/logs/smtp-sink.log 2>&1 &
  SINK_PID=$!
  trap 'kill $SINK_PID 2>/dev/null || true' EXIT
  sleep 1
fi

BIND_HOST="$(sed -n 's/^host *= *\(.*\)$/\1/p' "$CONFIG" | head -1)"
BIND_HOST="${BIND_HOST:-0.0.0.0}"
echo "==> веб-интерфейс: http://127.0.0.1:${PORT}/ (слушает ${BIND_HOST})"
echo "==> журнал: .cache/logs/certwatch.log"
echo "==> письма: .cache/mail/new/"
echo
exec "$PYTHON" -m certwatch --config "$CONFIG" --port "$PORT" "$@"
