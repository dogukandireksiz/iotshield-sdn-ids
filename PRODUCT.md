# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
- University professors evaluating a student ML project (course SE3513). They watch a live presentation and ask "what did you do first, what changed, what did v2 do, how much did the score rise?".
- The presenting students (Berat, Doğukan) click through it while explaining.
- After the talk the professors may also try it themselves (choose a model and a test file).
- Screen is undecided: a classroom projector (roughly 1280×720, read from a distance) or a laptop screen up close. Both must work.

## Product Purpose
A Streamlit demo that shows the measured story of an IoT intrusion-detection project: a first model chosen on a random 80/20 split looked strong (macro F1 0.673); session-grouped CV gave the honest score (0.499); a dataset rebuilt from the original PCAPs (v2) raised the fair 4-class score from 0.628 to 0.876; and a mixed capture from our own Mininet network, never used in training, shows how each model really does (0.270 / 0.264 / 0.634). Success: a professor can follow the story and check any number on screen.

## Positioning
Honest evaluation, not a high score. Every number is read from result files in `reports/` or computed live in the demo, and is shown next to the score the model "promised" when it was selected.

## Operating Context
Three tabs: Story (the four steps and the promised-vs-measured table), Try a model (one model × one test file, with metrics, phase table, per-class recall, confusion matrix), Compare (three models on the same file). Language toggle English (default) / Turkish. Test files: dataset sample, Mininet mixed 4-class capture, Mininet mixed 5-class capture with Bot (coming), upload.

## Capabilities and Constraints
- Stack fixed: Streamlit (Python). Only pandas, numpy, scikit-learn, matplotlib, seaborn, streamlit; no new libraries without asking. Styling via Streamlit theme config and custom CSS.
- Code must stay readable for a 3rd-year software engineering student: plain functions, no classes.
- Precise, non-absolute language ("the model scored …", not "the model cannot …").
- v2 has no Bot class; the DDoS score depends on a 32-byte SYN payload; the first model's dataset-sample score is inflated by leakage (81 % of sample rows were in its training data). These caveats must stay visible.

## Evidence on Hand
Result CSVs in `reports/` and `reports/v2/`, model files in `models/`, Mininet captures in `data/mininet/` (not in git). No testimonials or external claims.

## Product Principles
1. The story first: the order is first model → honest measurement → rebuilt data → real network test.
2. Every number is traceable to a file or a live computation.
3. Promise next to reality: each score is shown with what the model claimed.
4. Readable from the back of a classroom and usable up close.
5. Caveats are part of the result, not footnotes.

## Brand Commitments
- Visual direction chosen by the user (2026-11-30): the category standard, played straight — a clean ML dashboard. Quality bar: Linear / Vercel dashboards (restraint, precise hierarchy, hairline structure, few colours) and Weights & Biases / MLflow (model-comparison tables, metric charts the ML audience already reads).
