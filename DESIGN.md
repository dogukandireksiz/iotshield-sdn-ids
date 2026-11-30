# IoTShield Demo — Design System

This document records the visual system implemented in the IoTShield Streamlit demo (`app/app.py`, `app/style.py`, `app/theme_switch.py`, `.streamlit/config.toml`). Every value below is taken directly from the shipping code.

## 1. Design Direction

- **Category standard, played straight**: a restraint-focused ML evaluation dashboard built for university professors evaluating an intrusion-detection project, both on a classroom projector (~1280×720) and on a laptop up close.
- **Quality bar**: Linear / Vercel dashboards (clear hierarchy, hairline structure, few colours, no decorative chrome) combined with Weights & Biases / MLflow (scannable model-comparison tables and metric charts).
- **Guiding rules**:
  - Story first: `① First model` → `② Honest measurement` → `③ Fixed the data (v2)` → `④ Real network test`.
  - Promise beside reality: measured scores sit directly next to the score each model promised at selection time.
  - Caveats are part of the result (shown as quiet notes next to the numbers they qualify), not hidden footnotes.
  - No sidebar clutter (`initial_sidebar_state="collapsed"`), minimal Streamlit toolbar (`toolbarMode = "minimal"`), no emoji status badges, no drop shadows.

## 2. Colour Palettes (Light and Dark)

Both scenes share the same semantic tokens (`LIGHT` and `DARK` in `app/style.py`, mirrored in `.streamlit/config.toml` under `[theme.light]` and `[theme.dark]`).

| Token | Role | Light | Dark |
|---|---|---|---|
| `ground` | Page background (`backgroundColor`) | `#ffffff` | `#0f1115` |
| `raised` | Secondary surface / table headers (`secondaryBackgroundColor`) | `#f6f7f9` | `#161a21` |
| `line` | Hairline borders, dividers, chart grids (`borderColor`) | `#e5e7eb` | `#2a2f3a` |
| `line_strong` | Dumbbell connectors | `#cbd5e1` | `#3a4150` |
| `ink` | Primary text and chart legend markers (`textColor`) | `#111827` | `#e6e8ec` |
| `ink2` | Secondary text, captions, chart axes and ticks | `#4b5563` | `#a3abb8` |
| `accent` | Active selection and focus ring (`primaryColor`) | `#2563eb` | `#60a5fa` |
| `selection` | Text selection background | `#dbeafe` | `#1e3a5f` |
| `models.v1_random` | Series ① (First model, 80/20 RF) | `#d97706` | `#f59e0b` |
| `models.v1` | Series ② (v1 final, grouped CV LightGBM) | `#475569` | `#94a3b8` |
| `models.v2` | Series ③ (v2 final, rebuilt data LightGBM) | `#0f766e` | `#2dd4bf` |
| `marks.good` | Status: Found (`recall >= 0.8`) | `#15803d` | `#4ade80` |
| `marks.weak` | Status: Partly (`0.3 <= recall < 0.8`) | `#b45309` | `#fbbf24` |
| `marks.missed` | Status: Missed (`recall < 0.3`) | `#b91c1c` | `#f87171` |
| `marks.no_class` | Status: No such class (e.g. v2 on Botnet) | `#4b5563` | `#a3abb8` |
| `note` | Bold prefix of quiet notes (`Note:` / `Not:`) | `#b45309` | `#fbbf24` |
| `negative` | Negative signed difference to promised score | `#b91c1c` | `#f87171` |
| `positive` | Positive signed difference to promised score | `#15803d` | `#4ade80` |

## 3. Typography and Scale

- **UI typeface**: `sans-serif` (`.streamlit/config.toml`).
- **Chart typeface fallback** (`CHART_FONTS` in `app/style.py`): `Source Sans 3`, `Source Sans Pro`, `Noto Sans`, `Open Sans`, `DejaVu Sans` (fallback renders circled model glyphs ① ② ③).
- **Tabular numbers**: `font-variant-numeric: tabular-nums` is enforced on `[data-testid="stMetricValue"]`, `[data-testid="stDataFrame"]`, `.ios-big`, and `.ios-values` so decimals align vertically across rows and columns.
- **Type scale** (`PAGE_CSS` in `app/style.py`):
  - Story headline number (`.ios-big`): `2.25rem`, weight `600`, line-height `1.15`, `white-space: nowrap`
  - Page title (`h1`): `2rem`, letter-spacing `-0.01em`
  - Story multi-model value (`.ios-value span:last-child`): `1.6rem`, weight `600`, line-height `1.2`
  - Story step title (`.ios-step-title`): `1.25rem`, weight `600`, line-height `1.35`
  - Subtitle and tab labels: `1rem` (tabs weight `500`)
  - Story panel body copy: `0.95rem`
  - Captions, metric labels, step method line, quiet notes: `0.9rem` (line-height `1.45` for method and notes)
  - Story mini-model label (`.ios-value span:first-child`): `0.85rem`
- **Bilingual formatting** (`app/texts.py`): all visible strings are stored in `TEXTS["en"]` and `TEXTS["tr"]`. Numbers pass through `fmt()` so English uses `0.634` / `4,481` and Turkish uses `0,634` / `4.481`.

## 4. Layout and Spacing

- **Spacing unit**: `8px` (`0.5rem`) grid.
- **Container width**: `1280px` max-width (`CONTENT_MAX_WIDTH_PX`), top padding `1.25rem`, bottom padding `4rem`.
- **Border radius**: `8px` (`baseRadius = "8px"`), `showWidgetBorder = true`, no box shadows.
- **Header bar**: `[4, 2]` bottom-aligned columns — title and one-line subtitle on the left; right-aligned language (`English / Türkçe`) and theme (`Light / Dark`) segmented controls on the right.
- **Story step grid** (`st.container(key="steps")`):
  - `≥ 1200px`: 4 equal-height bordered panels in one row (`height="stretch"`). Title and method share `.ios-step-head` with `min-height: 6.2rem` so big numbers start on the same horizontal line in EN and TR at 1280px and 1440px without empty gaps between a title and its method line.
  - `641px–1199px`: 2 × 2 grid (`flex: 1 1 calc(50% - 1rem)`), `.ios-step-head` `min-height: 4.8rem`.
  - `≤ 640px`: single column (`100%`), `.ios-step-head` `min-height: 0`.
- **Try tab selector**: model choice (+ "About this model" expander) and test data choice (+ scenario selector or CSV uploader) sit side by side inside one bordered container (`gap="large"`).

## 5. Component Rules

- **Panels**: 1px solid hairline borders (`line`), `8px` radius, flat surface without elevation shadows.
- **Tables**: rendered with `hide_index=True` and `width="stretch"`. Every numeric column is right-aligned via `style.right_aligned()` (`TextColumn(..., alignment="right")`). Signed gap columns use `style.gap_css()` (red for negative, green for positive, weight `600`).
- **Recall status labels**: rendered as coloured words (`style.style_marks()` + `predict.recall_mark()`), never emojis:
  - `Found` / `Bulundu` (`good`): `recall >= 0.8` (`GOOD_RECALL`)
  - `Partly` / `Kısmen` (`weak`): `0.3 <= recall < 0.8` (`WEAK_RECALL`)
  - `Missed` / `Kaçırıldı` (`missed`): `recall < 0.3` (`MISSED_RECALL = WEAK_RECALL`, shared with plain-language summaries)
  - `No such class` / `Böyle bir sınıf yok` (`no_class`): used when the model does not include the evaluated class.
- **Quiet notes**: `style.quiet_note(label, text)` displays a `0.9rem` secondary-ink line prefixed with a bold `note`-coloured label directly beneath the table, metric, or selector it qualifies.
- **Keyboard and selection states**: `:focus-visible` uses a `2px solid accent` outline (`outline-offset: 2px`); `::selection` uses `selection` background and `ink` foreground.

## 6. Chart Rules

- **Rendering and isolation**: all charts use `matplotlib` (with `seaborn.heatmap` for confusion matrices) and are built and rendered through `style.show_chart(build_figure, *args, **pyplot_options)`. Both creation and drawing run inside `plt.rc_context(style.chart_settings(style.palette()))`, followed by `plt.close(fig)`. Global matplotlib defaults are never modified, isolating concurrent browser sessions in different themes.
- **Axes styling** (`style.style_axes`): top and right spines hidden; left and bottom spines in `line`; ticks and labels in `ink2`; subtle gridlines in `line` placed behind bars/markers (`set_axisbelow(True)`).
- **Font size**: `13pt` (`CHART_FONT_SIZE`) on Try and Compare charts for projector legibility; `11pt` (`STORY_CHART_FONT_SIZE`) on the full-width `12 × 3.2` in Story dumbbell chart so labels match body copy at full width.
- **Legends**: placed above the plot (`loc="lower center"`, `bbox_to_anchor=(0.5, 1.0)`, `frameon=False`) in neutral primary ink (`ink`), with hollow/outlined markers for *promised* and filled markers for *measured* — distinct from model ②'s slate colour in both themes.
- **Confusion matrix** (`try_tab.confusion_figure`): cells are shaded by **row share** (`0..1`) and annotated with raw count and row share (`count\nshare%`). Colormaps are generated by `style.readable_ramp(model_color)` and cell text colours by `style.readable_text_color()`, guaranteeing WCAG AA contrast `>= 4.5:1` (`MIN_LABEL_CONTRAST = 4.5`) for every cell in both light and dark themes.

## 7. Theme Switch and URL State

- **Dual-source synchronization** (`app/theme_switch.py`): Streamlit renders native widgets from browser `localStorage` (`stActiveTheme-<pathname>-v2`), whereas custom CSS and matplotlib charts read `?theme=light|dark` from `st.query_params` (defaulting to `light`).
- **No spurious reloads**:
  - `sync_theme()` runs once per session and only reloads if `localStorage` disagrees with the active URL theme (a fresh load of `/` with unset or Light `localStorage` does not reload).
  - `choose_theme()` resets its widget value from the URL on every run and only injects the reload script when `on_change=remember_theme_click` records an explicit click in the current tab. Another tab changing `localStorage` does not trigger a reload.
- **State preservation across theme reloads**: `?lang=...` (accepting `en`/`tr` or display names, normalised by `normalise_language_param()`) and URL-bound controls (`try_model`, `try_data`, `try_scenario`, `cmp_data` via `bind="query-params"`) are preserved in the URL when switching themes.
