"""Visual style of the IoTShield demo: colours shared by charts and tables, and one small CSS block.

The theme itself (background, text, accent colour, radius) is in .streamlit/config.toml. This file only adds what
the theme cannot set: content width, tabular numbers, the step panels of the Story tab and the recall labels.
"""

import html
import re

import matplotlib.colors
import matplotlib.pyplot as plt
import seaborn as sns
import streamlit as st

# Two palettes of the same visual system: a light scene and a dark scene. The page colours (background, text, accent)
# are also in .streamlit/config.toml ([theme.light] / [theme.dark]); this file holds what the theme cannot set.
LIGHT = {
    "ground": "#ffffff", "raised": "#f6f7f9", "line": "#e5e7eb", "line_strong": "#cbd5e1",
    "ink": "#111827", "ink2": "#4b5563", "accent": "#2563eb", "selection": "#dbeafe",
    # One colour per model. ① stays apart from the "Partly" text colour; it is used for fills, markers and large
    # numbers, where 3:1 contrast is enough.
    "models": {"v1_random": "#d97706", "v1": "#475569", "v2": "#0f766e"},
    "marks": {"good": "#15803d", "weak": "#b45309", "missed": "#b91c1c", "no_class": "#4b5563"},
    "note": "#b45309", "negative": "#b91c1c", "positive": "#15803d",
}
DARK = {
    "ground": "#0f1115", "raised": "#161a21", "line": "#2a2f3a", "line_strong": "#3a4150",
    "ink": "#e6e8ec", "ink2": "#a3abb8", "accent": "#60a5fa", "selection": "#1e3a5f",
    "models": {"v1_random": "#f59e0b", "v1": "#94a3b8", "v2": "#2dd4bf"},
    "marks": {"good": "#4ade80", "weak": "#fbbf24", "missed": "#f87171", "no_class": "#a3abb8"},
    "note": "#fbbf24", "negative": "#f87171", "positive": "#4ade80",
}
PALETTES = {"light": LIGHT, "dark": DARK}
DEFAULT_THEME = "light"

# Light values under the old names, for code that reads one fixed colour (training scripts, tests).
INK = LIGHT["ink"]
INK_SECONDARY = LIGHT["ink2"]
HAIRLINE = LIGHT["line"]
ACCENT = LIGHT["accent"]
MODEL_COLORS = LIGHT["models"]


THEME_PARAM = "theme"          # URL query parameter that holds the theme (?theme=dark), set by theme_switch.py


def active_theme():
    """The theme of this page: "light" or "dark", read from the URL (?theme=...); light when it is missing."""
    theme = st.query_params.get(THEME_PARAM)
    if theme in PALETTES:
        return theme
    return DEFAULT_THEME


def palette():
    """The colour dict of the active theme (see LIGHT / DARK)."""
    return PALETTES[active_theme()]


def model_color(model_key):
    """Colour of one model (①②③) in the active theme."""
    return palette()["models"][model_key]

CONTENT_MAX_WIDTH_PX = 1280
CHART_FONT_SIZE = 13          # readable on a projector
# Charts use a humanist sans close to the UI face (Source Sans is only a web font inside Streamlit).
CHART_FONTS = ["Source Sans 3", "Source Sans Pro", "Noto Sans", "Open Sans", "DejaVu Sans"]
STEPS_KEY = "steps"           # key of the Story step grid (CSS: 4 across on wide screens, 2 × 2 below)
STEPS_FOUR_ACROSS_PX = 1200
# Height of the title + method block of a Story step panel, measured in the browser on the longest heading
# (EN and TR) so the big numbers line up: 4 across (≥1200px) and 2 × 2 (below).
STEP_HEAD_MIN_WIDE = "6.2rem"   # 1-line title + 3-line method (98.7px at 1280 and 1440, EN and TR)
STEP_HEAD_MIN_TWO = "4.8rem"    # 1-line title + 2-line method (76.6px at 1100)

PAGE_CSS = """
<style>
[data-testid="stMainBlockContainer"] { max-width: %(width)dpx; padding-top: 1.25rem; padding-bottom: 4rem; }
[data-testid="stHeader"] { height: 0; min-height: 0; }
h1 { font-size: 2rem !important; padding: 0 !important; }
[data-testid="stMetricValue"], [data-testid="stDataFrame"], .ios-values { font-variant-numeric: tabular-nums; }
[data-testid="stMetricValue"] { font-weight: 600; letter-spacing: -0.01em; }
[data-testid="stMetricLabel"] p { color: %(ink2)s; font-size: 0.9rem; }
[data-testid="stCaptionContainer"] { opacity: 1 !important; font-size: 0.9rem; }
[data-testid="stCaptionContainer"], [data-testid="stCaptionContainer"] * { color: %(ink2)s !important; }
[data-testid="stElementToolbar"] { display: none; }
h1, h2, h3, h4 { letter-spacing: -0.01em; }
[data-testid="stHeaderActionElements"] { display: none; }
h3 { margin-top: 1.5rem; }
.stTabs [data-baseweb="tab-list"] { gap: 1.5rem; border-bottom: 1px solid %(line)s; }
.stTabs [data-baseweb="tab"] { padding: 0.6rem 0; font-weight: 500; }
.stTabs [data-baseweb="tab"] p { font-size: 1rem; }
::selection { background: %(selection)s; color: %(ink)s; }
:focus-visible { outline: 2px solid %(accent)s; outline-offset: 2px; }
.ios-subtitle { color: %(ink2)s; margin: -0.25rem 0 0.25rem 0; font-size: 1rem; }
.ios-big { font-size: 2.25rem !important; font-weight: 600; line-height: 1.15; letter-spacing: -0.01em; color: %(ink)s;
  font-variant-numeric: tabular-nums; margin: 0.25rem 0 0.5rem 0; white-space: nowrap; }
.ios-values { display: flex; gap: 0.9rem; flex-wrap: nowrap; margin: 0.25rem 0 0.5rem 0; }
.ios-value { display: flex; flex-direction: column; }
.ios-value > span:first-child { font-size: 0.85rem; color: %(ink2)s; white-space: nowrap; }
.ios-value > span:last-child { font-size: 1.6rem; font-weight: 600; line-height: 1.2; }
.ios-notes { margin: 0; padding-left: 1.1rem; color: %(ink)s; }
.ios-notes li { margin: 0.35rem 0; }
.ios-note { font-size: 0.9rem; color: %(ink2)s; margin: 0.25rem 0 0.75rem 0; line-height: 1.45; }
.ios-note strong.ios-note-label { color: %(note)s; }
.ios-note code { font-size: 0.85em; }
.st-key-%(steps)s [data-testid="stHorizontalBlock"] { flex-wrap: wrap; row-gap: 1rem; }
.st-key-%(steps)s [data-testid="stColumn"] { display: flex; }
.st-key-%(steps)s [data-testid="stColumn"] > div { flex: 1; }
.st-key-%(steps)s [data-testid="stMarkdownContainer"] p { font-size: 0.95rem; }
.ios-step-title { font-size: 1.3rem !important; font-weight: 700; line-height: 1.35 !important; letter-spacing: -0.01em;
  color: %(ink)s; margin: 0 0 0.35rem 0 !important; padding: 0 !important; }
.ios-badge { display: inline-flex; align-items: center; justify-content: center; width: 1.4em; height: 1.4em;
  border-radius: 999px; font-size: 0.9em; font-weight: 700; line-height: 1; color: %(ground)s !important;
  vertical-align: 0.04em; margin-right: 0.2em; font-variant-numeric: tabular-nums; }
.ios-badge-1 { background: %(m1)s; }
.ios-badge-2 { background: %(m2)s; }
.ios-badge-3 { background: %(m3)s; }
.ios-badge-4 { background: %(accent)s; }
.ios-step-title .ios-badge { width: 1.7rem; height: 1.7rem; font-size: 1.05rem; margin-right: 0.4rem;
  vertical-align: -0.15rem; }
.ios-step-method { font-size: 0.9rem; line-height: 1.45; color: %(ink2)s; margin: 0; }
/* Title + method share one block whose height fits the tallest real heading of the row, so the big
   numbers line up without an empty gap between a title and its method line. */
.ios-step-head { min-height: %(head_wide)s; }
@media (max-width: %(four)dpx) {
  .st-key-%(steps)s [data-testid="stColumn"] { flex: 1 1 calc(50%% - 1rem) !important; min-width: calc(50%% - 1rem) !important; }
  .ios-step-head { min-height: %(head_two)s; }
}
@media (max-width: 640px) {
  .st-key-%(steps)s [data-testid="stColumn"] { flex: 1 1 100%% !important; min-width: 100%% !important; }
  .ios-step-head { min-height: 0; }
}
</style>
"""


def inject_css():
    """Adds the page CSS of the active theme once per run (Streamlit re-runs the script on every interaction)."""
    colors = palette()
    models = colors["models"]
    values = {"width": CONTENT_MAX_WIDTH_PX, "ground": colors["ground"], "ink": colors["ink"], "ink2": colors["ink2"],
              "line": colors["line"], "accent": colors["accent"], "selection": colors["selection"],
              "note": colors["note"], "m1": models["v1_random"], "m2": models["v1"], "m3": models["v2"],
              "steps": STEPS_KEY, "four": STEPS_FOUR_ACROSS_PX - 1,
              "head_wide": STEP_HEAD_MIN_WIDE, "head_two": STEP_HEAD_MIN_TWO}
    st.markdown(PAGE_CSS % values, unsafe_allow_html=True)


def chart_settings(colors):
    """matplotlib settings for one chart in the given theme: page ground, text colours and fonts.

    Returned as a dict for plt.rc_context, so the global matplotlib defaults are never changed:
    two browsers in different themes share this Python process and must not mix colours.
    """
    # A list of families turns on matplotlib's font fallback: glyphs such as ① come from DejaVu Sans.
    settings = {"font.family": CHART_FONTS, "axes.edgecolor": colors["line"], "grid.color": colors["line"]}
    for name in ("figure.facecolor", "axes.facecolor", "savefig.facecolor"):
        settings[name] = colors["ground"]
    for name in ("text.color", "axes.labelcolor", "xtick.color", "ytick.color"):
        settings[name] = colors["ink2"]
    return settings


def show_chart(build_figure, *args, **pyplot_options):
    """Builds a chart with build_figure(*args) in the active theme, draws it and frees it.

    Building and drawing both happen inside the theme's rc_context (tick labels are created while drawing).
    """
    with plt.rc_context(chart_settings(palette())):
        fig = build_figure(*args)
        st.pyplot(fig, **pyplot_options)
    plt.close(fig)


def relative_luminance(rgb):
    """WCAG relative luminance of an (r, g, b) colour with channels between 0 and 1."""
    channels = []
    for value in rgb[:3]:
        if value <= 0.03928:
            channels.append(value / 12.92)
        else:
            channels.append(((value + 0.055) / 1.055) ** 2.4)
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]


def contrast_ratio(rgb_a, rgb_b):
    """WCAG contrast ratio between two colours (1 to 21)."""
    light, dark = sorted([relative_luminance(rgb_a), relative_luminance(rgb_b)], reverse=True)
    return (light + 0.05) / (dark + 0.05)


def readable_text_color(background_rgb):
    """Page ink or the page ground colour, whichever has the higher contrast on the given cell colour."""
    colors = palette()
    ink_rgb = matplotlib.colors.to_rgb(colors["ink"])
    ground_rgb = matplotlib.colors.to_rgb(colors["ground"])
    if contrast_ratio(background_rgb, ink_rgb) >= contrast_ratio(background_rgb, ground_rgb):
        return colors["ink"]
    return colors["ground"]


MIN_LABEL_CONTRAST = 4.5     # WCAG AA for normal text
RAMP_STEPS = 256


def readable_ramp(color):
    """A colormap from the page ground towards the model colour with readable cell labels (4.5:1 or more).

    Light theme: white to colour, stopping before the mid tones where ink labels drop below 4.5:1.
    Dark theme: raised layer to the full colour, leaving out only the mid tones where neither light ink nor dark
    ground labels reach 4.5:1 (cells below the gap take light labels, cells above it dark labels).
    Returns (colormap, strongest cell colour).
    """
    if active_theme() == "dark":
        full = matplotlib.colors.LinearSegmentedColormap.from_list("ramp", [palette()["raised"], color])
        positions = readable_positions(full, include_ground_labels=True)
    else:
        full = sns.light_palette(color, as_cmap=True)
        positions = readable_positions(full, include_ground_labels=False)
    colors = []
    for step in range(RAMP_STEPS):
        index = round(step * (len(positions) - 1) / (RAMP_STEPS - 1))
        colors.append(full(positions[index]))
    return matplotlib.colors.ListedColormap(colors), colors[-1]


def readable_positions(cmap, include_ground_labels):
    """Positions (0..1) of a colormap whose colour takes a label at 4.5:1 or more.

    Without ground labels the list stops at the first unreadable position (ink labels only, light theme).
    """
    ink_rgb = matplotlib.colors.to_rgb(palette()["ink"])
    ground_rgb = matplotlib.colors.to_rgb(palette()["ground"])
    positions = []
    for step in range(RAMP_STEPS + 1):
        position = step / RAMP_STEPS
        best = contrast_ratio(cmap(position), ink_rgb)
        if include_ground_labels:
            best = max(best, contrast_ratio(cmap(position), ground_rgb))
        if best >= MIN_LABEL_CONTRAST:
            positions.append(position)
        elif not include_ground_labels:
            break
    return positions


STEP_BADGES = {"①": "1", "②": "2", "③": "3", "④": "4"}


def stylize_badges_html(escaped_text):
    """Replaces circled digits ①–④ in already-escaped HTML with bold circular badges."""
    result = escaped_text
    for glyph, digit in STEP_BADGES.items():
        if glyph in result:
            result = result.replace(glyph, f'<span class="ios-badge ios-badge-{digit}">{digit}</span>')
    return result


def inline_markdown_html(text):
    """Escapes text, turns **bold** and `code` into HTML, and upgrades ①–④ to visible badges."""
    escaped = html.escape(text)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"`(.+?)`", r"<code>\1</code>", escaped)
    return stylize_badges_html(escaped)


def quiet_note(label, text):
    """A caption-sized caveat line with a bold label (e.g. "Note"), placed next to what it qualifies."""
    st.markdown(f'<p class="ios-note"><strong class="ios-note-label">{html.escape(label)}</strong> '
                f'{inline_markdown_html(text)}</p>', unsafe_allow_html=True)


def quiet_caption(text):
    """A caption-sized line rendered as HTML so inline ①–④ badges stay crisp and visible."""
    st.markdown(f'<p class="ios-note">{inline_markdown_html(text)}</p>', unsafe_allow_html=True)


def right_aligned(columns):
    """column_config that right-aligns the given (number) columns of a st.dataframe."""
    config = {}
    for name in columns:
        config[name] = st.column_config.TextColumn(name, alignment="right")
    return config


def step_head_html(title_text, method_text):
    """Title and method line of a Story step. Both blocks have a minimum height (CSS), so the big numbers of the
    four steps start on one line even when a title or method wraps."""
    return (f'<div class="ios-step-head"><h4 class="ios-step-title">'
            f'{stylize_badges_html(html.escape(title_text))}</h4>'
            f'<p class="ios-step-method">{html.escape(method_text)}</p></div>')


def big_number_html(value_text, label_text):
    """One large number for a Story step; the label is kept for screen readers only (aria-label)."""
    return (f'<p class="ios-big" aria-label="{html.escape(label_text)}: {html.escape(value_text)}">'
            f'{html.escape(value_text)}</p>')


def model_values_html(items):
    """Small row of labelled numbers, each in its model colour.

    items: list of (model key, label text, value text). Returns an HTML string (texts are escaped).
    """
    parts = []
    for key, label, value in items:
        color = palette()["models"].get(key, palette()["ink"])
        parts.append(f'<div class="ios-value"><span>{stylize_badges_html(html.escape(label))}</span>'
                     f'<span style="color:{color}">{html.escape(value)}</span></div>')
    return '<div class="ios-values">' + "".join(parts) + "</div>"


def notes_html(lines):
    """A plain bulleted list as HTML (the limitations notes); every line is escaped."""
    items = "".join(f"<li>{html.escape(line)}</li>" for line in lines)
    return f'<ul class="ios-notes">{items}</ul>'


def mark_css(code):
    """CSS for one recall cell: text colour of its label code ("good" / "weak" / "missed"), else nothing."""
    color = palette()["marks"].get(code)
    if color is None:
        return ""
    return f"color: {color}; font-weight: 600"


def style_marks(table, codes):
    """Colours the cells of a display table by a table of the same shape holding label codes."""
    css = codes.map(mark_css)
    css.index = table.index
    css.columns = table.columns

    def cell_styles(_):
        return css

    return table.style.apply(cell_styles, axis=None)


def gap_css(text):
    """CSS for a signed difference text such as "-0.403" / "−0,403" / "+0.012": red when negative."""
    if not isinstance(text, str) or not text.strip():
        return ""
    if text.strip()[0] in "-−":
        return f"color: {palette()['negative']}; font-weight: 600"
    if text.strip()[0] == "+":
        return f"color: {palette()['positive']}; font-weight: 600"
    return ""


def style_axes(ax, font_size=CHART_FONT_SIZE):
    """Common look of every matplotlib chart: no top/right frame, light grid, readable font size."""
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    colors = palette()
    for side in ("left", "bottom"):
        ax.spines[side].set_color(colors["line"])
    ax.tick_params(colors=colors["ink2"], labelsize=font_size)
    for label in (ax.xaxis.label, ax.yaxis.label):
        label.set_color(colors["ink2"])
        label.set_fontsize(font_size)
    ax.grid(axis="x", color=colors["line"], linewidth=0.8)
    ax.set_axisbelow(True)
