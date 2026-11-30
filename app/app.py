"""IoTShield Streamlit demo. Run with: streamlit run app/app.py

Three tabs (WP-R6):
1. Story: first model -> honest evaluation -> rebuilt data -> real network test (story_tab.py).
2. Try a model: one of three models on one test file (try_tab.py).
3. Compare: the three models side by side on the same file (compare_tab.py).

Models (app/demo_models.json): ① first model (random 80/20, tuned RandomForest, models/best_model.joblib),
② v1 final and ③ v2 final (session-grouped CV, LightGBM). For dataset sample flows v1/v2 use the evaluation model of
CV fold 0 (built by app/train_demo_models.py), so the score is a held-out score; other files use the final model.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT))

import streamlit as st

from compare_tab import render_compare_tab
from test_data import load_presets   # app/ is on sys.path when streamlit runs app/app.py
from texts import DEFAULT_LANG, LANGUAGES, t
from story_tab import render_story_tab
from style import inject_css
from theme_switch import choose_theme, sync_theme
from try_tab import render_try_tab

INFO_PATH = ROOT / "app" / "demo_models.json"
COMPARE_PATH = ROOT / "app" / "samples" / "v1_vs_v2.csv"   # written by app/train_demo_models.py


def load_info():
    """Reads the demo model description (app/demo_models.json); None if it is missing."""
    if not INFO_PATH.exists():
        return None
    return json.loads(INFO_PATH.read_text(encoding="utf-8"))


def missing_files(info):
    """Lists the model and sample files named in demo_models.json that are not on disk."""
    missing = []
    for item in info.values():
        paths = [item["model"]]
        if "sample" in item:
            paths.append(item["sample"])
        if "final_model" in item:
            paths.append(item["final_model"]["model"])
        for path in paths:
            if not (ROOT / path).exists():
                missing.append(path)
    return missing


def normalise_language_param():
    """Accepts ?lang=tr / ?lang=en as well as the shown names (?lang=Türkçe) in the URL.

    The bound language switch stores the shown name in the URL, so a short code typed by hand is rewritten to it
    before the switch reads the URL. An unknown value is removed, which falls back to the default language.
    """
    value = st.query_params.get("lang")
    if value is None or value in LANGUAGES.values():
        return
    code = value.strip().lower()
    if code in LANGUAGES:
        st.query_params["lang"] = LANGUAGES[code]
        # The switch has already read the URL for this run, so its starting value is set here as well.
        st.session_state["lang"] = code
    else:
        del st.query_params["lang"]


def start_language():
    """Default of the language switch: none when its value is already in session state (set from the URL),
    because Streamlit warns when a widget gets both a default and a session-state value."""
    if "lang" in st.session_state:
        return None
    return DEFAULT_LANG


def choose_language():
    """Header row: title and subtitle on the left; language and Light / Dark switches on the right.

    Returns the language code. The language is bound to the URL (?lang=tr), so it survives the reload that a theme
    switch makes.
    """
    left, right = st.columns([4, 2], vertical_alignment="bottom")
    with right:
        with st.container(horizontal=True, horizontal_alignment="right"):
            lang = st.segmented_control(t("lang_label", DEFAULT_LANG), list(LANGUAGES), default=start_language(),
                                        required=True, format_func=LANGUAGES.get, key="lang",
                                        label_visibility="collapsed", bind="query-params")
            choose_theme(lang)
    with left:
        st.title("IoTShield")
        st.markdown(f'<p class="ios-subtitle">{t("app_subtitle", lang)}</p>', unsafe_allow_html=True)
    return lang


st.set_page_config(page_title="IoTShield", layout="wide", initial_sidebar_state="collapsed")
inject_css()
sync_theme()
# Language choice first, so every text below uses it; the key keeps the choice in st.session_state.
normalise_language_param()
lang = choose_language()

info = load_info()
if info is None or missing_files(info):
    files = ", ".join(f"`{p}`" for p in missing_files(info)) if info else f"`{INFO_PATH.relative_to(ROOT)}`"
    st.error(t("missing_files", lang, files=files))
    st.stop()

presets = load_presets()

# A key keeps the open tab when a control inside a tab changes the page below it (otherwise it jumps back to Story).
tab_story, tab_try, tab_compare = st.tabs([t("tab_story", lang), t("tab_try", lang), t("tab_compare", lang)],
                                          key="main_tabs")
with tab_story:
    render_story_tab(info, presets, COMPARE_PATH, ROOT, lang)
with tab_compare:
    render_compare_tab(info, presets, lang)
with tab_try:
    render_try_tab(info, presets, lang)
