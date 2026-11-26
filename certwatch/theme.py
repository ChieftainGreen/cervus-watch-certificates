"""Оформление веб-интерфейса: CSS-переменные, две темы оформления, тёмный режим.

Всё оформление держится на CSS-переменных, поэтому светлая и тёмная темы — это
два набора значений, а не два набора стилей. Шаблоны («Компакт» и «Классика»)
меняют плотность и форму, но не цвета: администратор может выбрать удобную
плотность, а ночью — тёмный режим, в любом сочетании.

Оформление намеренно без внешних шрифтов и CDN: сервис должен одинаково
выглядеть в закрытом контуре без доступа в интернет.
"""

from __future__ import annotations

PRESET_COMPACT = "compact"
PRESET_CLASSIC = "classic"
PRESETS: dict[str, str] = {
    PRESET_COMPACT: "Компакт",
    PRESET_CLASSIC: "Классика",
}
DEFAULT_PRESET = PRESET_CLASSIC

THEME_LIGHT = "light"
THEME_DARK = "dark"

COOKIE_THEME = "cw_theme"
COOKIE_PRESET = "cw_preset"
COOKIE_MAX_AGE = 60 * 60 * 24 * 365

FONT_STACK = (
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Ubuntu, "
    "'Noto Sans', Arial, sans-serif"
)
MONO_STACK = "ui-monospace, 'JetBrains Mono', SFMono-Regular, Menlo, Consolas, monospace"

# CSS написан обычной строкой (не f-строкой): фигурные скобки в стилях — не
# повод для экранирования, а подстановки делаются через replace().
_CSS_TEMPLATE = """
:root {
  --cw-bg: #f2f4f7;
  --cw-surface: #ffffff;
  --cw-surface-2: #fafbfc;
  --cw-border: #e4e7ee;
  --cw-border-strong: #d3d8e2;
  --cw-text: #141922;
  --cw-text-2: #4b5563;
  --cw-muted: #79828f;
  --cw-hover: #f4f6fa;
  --cw-shadow: 0 1px 2px rgba(16, 24, 40, .04), 0 8px 24px -12px rgba(16, 24, 40, .12);

  --cw-ok: #15803d;
  --cw-ok-bg: #e7f8ec;
  --cw-ok-dot: #22c55e;
  --cw-warn: #a16207;
  --cw-warn-bg: #fdf5e2;
  --cw-warn-dot: #f59e0b;
  --cw-alert: #b42318;
  --cw-alert-bg: #fdeceb;
  --cw-alert-dot: #ef4444;
  --cw-crit: #5b21b6;
  --cw-crit-bg: #f1ecfe;
  --cw-crit-dot: #8b5cf6;
  --cw-debug: #52606f;
  --cw-debug-bg: #eef1f5;

  /* Фон строк. WARNING — заметно жёлтый, ALERT — насыщенный красный:
     на светлом фоне бледные оттенки не читались и ALERT путался с обычной строкой. */
  --cw-row-warn: #fdf0c8;
  --cw-row-alert: #ffd9d4;
  --cw-row-crit: #efe7fe;
  /* Акцентная полоса слева — ещё контрастнее фона. */
  --cw-row-warn-bar: #e0a92b;
  --cw-row-alert-bar: #dc3b28;
  --cw-row-crit-bar: #7c3aed;
}

body.body--dark {
  --cw-bg: #101318;
  --cw-surface: #171b22;
  --cw-surface-2: #1c2129;
  --cw-border: #262c36;
  --cw-border-strong: #333b48;
  --cw-text: #e8ecf3;
  --cw-text-2: #b3bcc9;
  --cw-muted: #8b95a4;
  --cw-hover: #1e242d;
  --cw-shadow: 0 1px 2px rgba(0, 0, 0, .4), 0 10px 30px -18px rgba(0, 0, 0, .8);

  --cw-ok: #6ee7a0;
  --cw-ok-bg: #14301f;
  --cw-ok-dot: #34d399;
  --cw-warn: #f2c267;
  --cw-warn-bg: #332a13;
  --cw-warn-dot: #fbbf24;
  --cw-alert: #ff9d94;
  --cw-alert-bg: #3a1a19;
  --cw-alert-dot: #f87171;
  --cw-crit: #c9b0ff;
  --cw-crit-bg: #241a3d;
  --cw-crit-dot: #a78bfa;
  --cw-debug: #a8b3c1;
  --cw-debug-bg: #222833;

  /* В темноте подмешиваем цвет к фону заметно: прежние почти-чёрные оттенки
     визуально не отличались от обычной строки (#171b22). */
  --cw-row-warn: #4a3c0c;
  --cw-row-alert: #6b1a12;
  --cw-row-crit: #392a5e;
  --cw-row-warn-bar: #f0b429;
  --cw-row-alert-bar: #f2543d;
  --cw-row-crit-bar: #a78bfa;
}

html, body {
  background: var(--cw-bg) !important;
  color: var(--cw-text) !important;
  font-family: __FONT__;
}

.nicegui-content { padding: 0 !important; }
.q-page { min-height: 0 !important; }

.cw-shell {
  max-width: 1360px;
  margin: 0 auto;
  padding: 22px 24px 30px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

/* ---------- шапка ---------- */
.cw-head {
  display: flex; align-items: center; justify-content: space-between;
  gap: 18px; flex-wrap: wrap;
}
.cw-brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
.cw-logo {
  width: 38px; height: 38px; flex: 0 0 38px;
  display: grid; place-items: center;
  border-radius: 12px;
  background: linear-gradient(150deg, #4f46e5, #7c3aed);
  color: #fff;
  box-shadow: 0 6px 16px -8px rgba(79, 70, 229, .9);
}
.cw-title { font-size: 18px; font-weight: 650; letter-spacing: -.01em; line-height: 1.2; margin: 0; }
.cw-sub { font-size: 12.5px; color: var(--cw-muted); line-height: 1.35; margin: 2px 0 0; }

.cw-tools { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }

.cw-seg {
  display: inline-flex;
  background: var(--cw-surface);
  border: 1px solid var(--cw-border);
  border-radius: 11px;
  padding: 3px;
  gap: 2px;
  box-shadow: var(--cw-shadow);
}
.cw-seg-btn {
  border: 0; background: transparent; cursor: pointer;
  font: inherit; font-size: 12.5px; font-weight: 550;
  color: var(--cw-text-2);
  padding: 5px 11px; border-radius: 8px;
  transition: background .15s ease, color .15s ease;
}
.cw-seg-btn:hover { background: var(--cw-hover); }
.cw-seg-btn.is-on { background: var(--cw-text); color: var(--cw-surface); }

.cw-icon-btn {
  border: 1px solid var(--cw-border); background: var(--cw-surface); cursor: pointer;
  width: 34px; height: 34px; border-radius: 11px;
  display: grid; place-items: center; color: var(--cw-text-2);
  box-shadow: var(--cw-shadow);
  transition: background .15s ease, color .15s ease;
}
.cw-icon-btn:hover { background: var(--cw-hover); color: var(--cw-text); }
.cw-icon-btn.is-spinning svg { animation: cw-spin 1s linear infinite; }
@keyframes cw-spin { to { transform: rotate(360deg); } }

/* ---------- статистика ---------- */
.cw-stats { display: flex; gap: 8px; flex-wrap: wrap; }
.cw-chip {
  display: inline-flex; align-items: center; gap: 7px;
  background: var(--cw-surface);
  border: 1px solid var(--cw-border);
  border-radius: 10px;
  padding: 6px 11px;
  font-size: 12.5px;
  color: var(--cw-text-2);
  box-shadow: var(--cw-shadow);
  white-space: nowrap;
}
.cw-chip b { color: var(--cw-text); font-weight: 650; }
.cw-dot { width: 8px; height: 8px; border-radius: 50%; flex: 0 0 8px; }
.cw-dot.ok { background: var(--cw-ok-dot); }
.cw-dot.warn { background: var(--cw-warn-dot); }
.cw-dot.alert { background: var(--cw-alert-dot); }
.cw-dot.crit { background: var(--cw-crit-dot); }
.cw-dot.debug { background: var(--cw-muted); }

/* ---------- панель ---------- */
.cw-panel {
  background: var(--cw-surface);
  border: 1px solid var(--cw-border);
  border-radius: 16px;
  box-shadow: var(--cw-shadow);
  overflow: hidden;
}

.cw-meta {
  display: flex; align-items: center; justify-content: space-between;
  gap: 12px; flex-wrap: wrap;
  padding: 11px 16px;
  border-bottom: 1px solid var(--cw-border);
  background: var(--cw-surface-2);
  font-size: 12.5px;
  color: var(--cw-muted);
}
.cw-meta b { color: var(--cw-text-2); font-weight: 600; }

.cw-progress { height: 2px; width: 100%; overflow: hidden; background: transparent; }
.cw-progress span {
  display: block; height: 2px; width: 34%;
  background: linear-gradient(90deg, transparent, #6366f1, transparent);
  animation: cw-slide 1.1s linear infinite;
}
@keyframes cw-slide {
  from { transform: translateX(-100%); }
  to { transform: translateX(400%); }
}

/* ---------- таблица ---------- */
.cw-table { display: flex; flex-direction: column; }

.cw-row {
  display: grid;
  align-items: center;
  gap: 14px;
  padding: 11px 16px;
  border-bottom: 1px solid var(--cw-border);
  cursor: pointer;
  transition: background .12s ease;
  position: relative;
}
.cw-row:last-child { border-bottom: 0; }
.cw-row:hover { background: var(--cw-hover); }

.cw-row.level-warning { background: var(--cw-row-warn); }
.cw-row.level-alert { background: var(--cw-row-alert); }
.cw-row.level-critical { background: var(--cw-row-crit); }
.cw-row.level-warning:hover { filter: brightness(.985); }
.cw-row.level-alert:hover { filter: brightness(.985); }
.cw-row.level-critical:hover { filter: brightness(.97); }
.cw-row.is-debug { background: var(--cw-surface-2); }
.cw-row.is-debug .cw-name { color: var(--cw-text-2); }

body.body--dark .cw-row.level-warning:hover,
body.body--dark .cw-row.level-alert:hover,
body.body--dark .cw-row.level-critical:hover { filter: brightness(1.18); }

.cw-row.level-critical::before,
.cw-row.level-alert::before,
.cw-row.level-warning::before {
  content: ""; position: absolute; left: 0; top: 0; bottom: 0; width: 4px;
}
/* Полоса слева — насыщеннее фона, чтобы уровень читался боковым зрением. */
.cw-row.level-critical::before { background: var(--cw-row-crit-bar); }
.cw-row.level-alert::before { background: var(--cw-row-alert-bar); }
.cw-row.level-warning::before { background: var(--cw-row-warn-bar); }

.cw-th {
  padding: 9px 16px;
  border-bottom: 1px solid var(--cw-border);
  background: var(--cw-surface-2);
  font-size: 11px;
  font-weight: 650;
  letter-spacing: .05em;
  text-transform: uppercase;
  color: var(--cw-muted);
  display: grid;
  align-items: center;
  gap: 14px;
}

.cw-name { font-weight: 600; font-size: 13.5px; color: var(--cw-text); line-height: 1.3; }
.cw-name-debug {
  font-size: 10px; font-weight: 650; text-transform: uppercase; letter-spacing: .04em;
  color: var(--cw-debug); background: var(--cw-debug-bg);
  border-radius: 5px; padding: 1px 5px; margin-left: 6px; vertical-align: 1px;
}
.cw-url {
  font-size: 11.5px; color: var(--cw-muted);
  font-family: __MONO__;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  line-height: 1.4; margin-top: 1px;
}

.cw-days { font-size: 13px; font-weight: 600; font-variant-numeric: tabular-nums; }
.cw-days.ok { color: var(--cw-text); }
.cw-days.warn { color: var(--cw-warn); }
.cw-days.alert { color: var(--cw-alert); }
.cw-days.crit { color: var(--cw-crit); }
.cw-days-sub { font-size: 11.5px; color: var(--cw-muted); font-variant-numeric: tabular-nums; }

.cw-trust { font-size: 12.5px; line-height: 1.35; }
.cw-trust.ok { color: var(--cw-text-2); }
.cw-trust.bad { color: var(--cw-warn); font-weight: 550; }

.cw-http {
  font-size: 12px; color: var(--cw-text-2);
  font-family: __MONO__; font-variant-numeric: tabular-nums;
}
.cw-http.bad { color: var(--cw-warn); font-weight: 600; }

.cw-badge {
  display: inline-flex; align-items: center; gap: 5px;
  border-radius: 999px;
  padding: 2.5px 9px;
  font-size: 11px; font-weight: 650; letter-spacing: .01em;
  white-space: nowrap;
}
.cw-badge.ok { background: var(--cw-ok-bg); color: var(--cw-ok); }
/* На цветной строке бледные бейджи терялись — даём плотную заливку. */
.cw-badge.warn { background: var(--cw-warn); color: #fff; }
.cw-badge.alert { background: var(--cw-alert); color: #fff; }
.cw-badge.crit { background: var(--cw-crit); color: #fff; }
body.body--dark .cw-badge.warn { background: #a16207; color: #fff; }
body.body--dark .cw-badge.alert { background: #b42318; color: #fff; }
body.body--dark .cw-badge.crit { background: #6d28d9; color: #fff; }
.cw-badge.debug { background: var(--cw-debug-bg); color: var(--cw-debug); }

.cw-note { font-size: 12px; color: var(--cw-text-2); line-height: 1.35; }
.cw-note.muted { color: var(--cw-muted); }

.cw-empty { padding: 40px 20px; text-align: center; color: var(--cw-muted); font-size: 13px; }

/* ---------- подвал ---------- */
.cw-foot {
  display: flex; align-items: center; justify-content: space-between;
  gap: 14px; flex-wrap: wrap;
  font-size: 11.5px; color: var(--cw-muted);
  padding: 0 4px;
}
.cw-legend { display: flex; gap: 12px; flex-wrap: wrap; align-items: center; }
.cw-legend span { display: inline-flex; align-items: center; gap: 5px; }

/* ---------- диалог ---------- */
.cw-dialog { padding: 20px 22px; max-width: 720px; }
.cw-dialog .cw-url { margin-top: 2px; white-space: normal; word-break: break-all; }
.cw-dl {
  display: grid; grid-template-columns: 150px 1fr; gap: 6px 14px;
  margin-top: 16px; font-size: 12.5px;
}
.cw-dl dt { color: var(--cw-muted); }
.cw-dl dd { margin: 0; color: var(--cw-text); word-break: break-word; }
.cw-chain { display: flex; flex-direction: column; gap: 4px; margin-top: 4px; }
.cw-chain-item {
  display: flex; gap: 8px; align-items: baseline;
  font-size: 11.5px; color: var(--cw-text-2);
  font-family: __MONO__;
  border-left: 2px solid var(--cw-border-strong);
  padding-left: 8px;
}
.cw-chain-item .cw-ca {
  font-family: __FONT__; font-size: 10px; text-transform: uppercase;
  letter-spacing: .04em; color: var(--cw-muted);
  white-space: nowrap;
}

/* ---------- шаблон: Компакт ---------- */
body.cw-preset-compact .cw-shell { padding: 14px 16px 20px; gap: 10px; max-width: none; }
body.cw-preset-compact .cw-head { gap: 12px; }
body.cw-preset-compact .cw-logo { width: 32px; height: 32px; flex-basis: 32px; border-radius: 10px; }
body.cw-preset-compact .cw-title { font-size: 16px; }
body.cw-preset-compact .cw-sub { font-size: 11.5px; }
body.cw-preset-compact .cw-chip { padding: 4px 9px; font-size: 12px; border-radius: 8px; }
body.cw-preset-compact .cw-panel { border-radius: 12px; }
body.cw-preset-compact .cw-meta { padding: 8px 12px; font-size: 12px; }
body.cw-preset-compact .cw-row { padding: 7px 12px; gap: 10px; }
body.cw-preset-compact .cw-th { padding: 6px 12px; gap: 10px; font-size: 10.5px; }
body.cw-preset-compact .cw-name { font-size: 13px; }
body.cw-preset-compact .cw-url { font-size: 11px; }
body.cw-preset-compact .cw-days { font-size: 12.5px; }
body.cw-preset-compact .cw-badge { padding: 2px 8px; font-size: 10.5px; }
body.cw-preset-compact .cw-note { font-size: 11.5px; }
body.cw-preset-compact .cw-seg-btn { padding: 4px 9px; font-size: 12px; }
body.cw-preset-compact .cw-icon-btn { width: 30px; height: 30px; border-radius: 9px; }

/* ---------- шаблон: Классика ---------- */
body.cw-preset-classic .cw-row { padding: 13px 18px; }
body.cw-preset-classic .cw-th { padding: 10px 18px; }
body.cw-preset-classic .cw-name { font-size: 14px; }
body.cw-preset-classic .cw-days { font-size: 13.5px; }
body.cw-preset-classic .cw-panel { border-radius: 18px; }

/* ---------- сетка колонок (зависит от шаблона) ---------- */
body.cw-preset-compact .cw-row,
body.cw-preset-compact .cw-th {
  grid-template-columns: minmax(190px, 2.3fr) 122px 132px 78px minmax(160px, 2fr);
}
body.cw-preset-classic .cw-row,
body.cw-preset-classic .cw-th {
  grid-template-columns: minmax(240px, 2.5fr) 158px 166px 90px minmax(200px, 2.1fr);
}

/* ---------- адаптивность ---------- */
@media (max-width: 1000px) {
  body .cw-row, body .cw-th {
    grid-template-columns: minmax(150px, 1.8fr) 104px 118px minmax(130px, 1.5fr) !important;
  }
  .cw-col-http { display: none !important; }
}
@media (max-width: 720px) {
  .cw-shell { padding: 12px; }
  body .cw-row, body .cw-th {
    grid-template-columns: minmax(130px, 1.7fr) 96px minmax(110px, 1.2fr) !important;
  }
  .cw-col-trust { display: none !important; }
  .cw-dl { grid-template-columns: 1fr; gap: 2px; }
  .cw-dl dt { margin-top: 6px; }
}
"""

LOGO_SVG = (
    '<svg width="21" height="21" viewBox="0 0 24 24" fill="none" aria-hidden="true">'
    '<path d="M12 2.6 4.6 5.6v6c0 4.9 3.1 8.4 7.4 9.8 4.3-1.4 7.4-4.9 7.4-9.8v-6L12 2.6Z"'
    ' stroke="currentColor" stroke-width="1.7" stroke-linejoin="round"/>'
    '<path d="m8.9 11.7 2.2 2.2 4-4.1" stroke="currentColor" stroke-width="1.8"'
    ' stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)

SUN_SVG = (
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4"/>'
    '<path d="M12 2.6v2M12 19.4v2M2.6 12h2M19.4 12h2M5.4 5.4l1.4 1.4M17.2 17.2l1.4 1.4'
    'M18.6 5.4l-1.4 1.4M6.8 17.2l-1.4 1.4"/></svg>'
)

MOON_SVG = (
    '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
    'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M20.2 14.3A8.3 8.3 0 0 1 9.7 3.8 8.6 8.6 0 1 0 20.2 14.3Z"/></svg>'
)


def css() -> str:
    """Полный CSS страницы с подставленными семействами шрифтов."""
    return _CSS_TEMPLATE.replace("__FONT__", FONT_STACK).replace("__MONO__", MONO_STACK)
