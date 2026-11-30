"""Light / Dark switch of the demo (top right, next to the language switch).

Two places must agree on the theme:
- Streamlit draws its own widgets (tables, controls) from the theme stored in the browser's localStorage
  ([theme.light] or [theme.dark] in .streamlit/config.toml);
- our CSS and charts read the theme from the URL (?theme=dark), because st.context.theme can be wrong on the first
  run after a page load.
The switch writes both and reloads the page. The language is kept in the URL too (?lang=tr), so it survives.
"""

import json

import streamlit as st

from style import PALETTES, THEME_PARAM, active_theme
from texts import LANGUAGES, t

THEME_KEY = "theme_choice"
SYNCED_KEY = "theme_synced"
# Names Streamlit stores for the two configured themes (see the theme cache in Streamlit's frontend).
STORED_NAMES = {"light": "Light", "dark": "Dark"}

SCRIPT = """
<script>
(function () {
  const key = "stActiveTheme-" + window.location.pathname + "-v2";
  const wanted = %(wanted)s;
  const stored = window.localStorage.getItem(key);
  const sameStored = stored === JSON.stringify(wanted) || (%(wanted_type)s === "light" && stored === null);
  const url = new URL(window.location.href);
  const urlTheme = url.searchParams.get(%(param)s) || "light";
  if (sameStored && urlTheme === %(wanted_type)s) { return; }
  window.localStorage.setItem(key, JSON.stringify(wanted));
  url.searchParams.set(%(param)s, %(wanted_type)s);
  if (%(lang)s) { url.searchParams.set("lang", %(lang)s); }
  window.location.replace(url.toString());
})();
</script>
"""


def theme_script(theme, lang=None):
    """JavaScript that stores the theme for Streamlit and in the URL, and reloads only if something changed.

    The language is written into the URL as well: the language switch drops its URL value when it equals the value
    already in session state, and the reload would otherwise fall back to English.
    """
    values = {"wanted": json.dumps(STORED_NAMES[theme]), "wanted_type": json.dumps(theme),
              "param": json.dumps(THEME_PARAM), "lang": json.dumps(LANGUAGES.get(lang, ""))}
    return SCRIPT % values


def sync_theme():
    """Once per browser session: make Streamlit's stored theme match the URL theme (default light)."""
    if st.session_state.get(SYNCED_KEY):
        return
    st.session_state[SYNCED_KEY] = True
    st.html(theme_script(active_theme()), unsafe_allow_javascript=True)


REQUEST_KEY = "theme_request"


def remember_theme_click():
    """on_change of the switch: a click in THIS tab asks for the other theme (read once in choose_theme)."""
    st.session_state[REQUEST_KEY] = st.session_state[THEME_KEY]


def choose_theme(lang):
    """Segmented control Light / Dark. Only an explicit click in this tab stores the theme and reloads the page.

    The switch's value is reset from the URL on every run. Without this, a session that outlives a reload (or a
    URL changed by hand) kept the old value, and "value != URL theme" reloaded the page into the old theme by
    itself, which also reset the test data choice.
    """
    shown = active_theme()
    st.session_state[THEME_KEY] = shown
    labels = {}
    for name in PALETTES:
        labels[name] = t("theme_" + name, lang)
    st.segmented_control(t("theme_label", lang), list(PALETTES), required=True, format_func=labels.get,
                         key=THEME_KEY, label_visibility="collapsed", on_change=remember_theme_click)
    wanted = st.session_state.pop(REQUEST_KEY, None)
    if wanted in PALETTES and wanted != shown:
        st.html(theme_script(wanted, lang), unsafe_allow_javascript=True)
    return shown
