"""Shared evaluation code.

All experiments use the same fold split (get_folds) and the same evaluation function (run_cv).
"""
import os
import time

import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import confusion_matrix, f1_score, recall_score
from sklearn.model_selection import StratifiedKFold

# 3 folds with a fixed seed.
N_SPLITS = 3
RANDOM_STATE = 42

# A new session starts when the gap to the previous minute is larger than 1 minute.
SESSION_GAP_MINUTES = 1

# Fixed class order for the confusion matrix and the recall columns.
CLASSES = ["Benign", "Dos", "DDoS", "Bot", "Prob"]

# The clean subset (broken == False) of the original data contains only these two classes.
CLEAN_CLASSES = ["Benign", "Dos"]


def make_groups(df, label_col="Label", minute_col="minute"):
    """Assigns a session group to every row (e.g. "Bot_0", "Bot_1").

    Within each class the minutes are sorted; a new session starts when the gap to the
    previous minute is larger than SESSION_GAP_MINUTES. Returns a Series with the index of df.
    """
    # clean() gives 'minute' as an integer (minutes since 1970), so differences are in minutes.
    groups = pd.Series(index=df.index, dtype=object)

    for label in df[label_col].unique():
        rows = df[label_col] == label
        minutes = np.sort(df.loc[rows, minute_col].unique())

        # Consecutive minutes form one session; if neighbouring minutes ended up in
        # different folds, flows of up to 120 s would leak across the fold boundary.
        gaps = np.diff(minutes, prepend=minutes[0])
        new_session = gaps > SESSION_GAP_MINUTES
        session_ids = np.cumsum(new_session)

        minute_to_session = pd.Series(session_ids, index=minutes)
        session_of_row = df.loc[rows, minute_col].map(minute_to_session)
        groups[rows] = label + "_" + session_of_row.astype(str)

    return groups


def group_names(df, label_col="Label", groups=None):
    """Returns the session group name of every row (a Series with the index of df).

    groups=None: computed from minute gaps with make_groups (original behaviour).
    groups="session" or another column name: Label + "_" + that column (the original session name in v2).
    """
    # In v2, make_groups splits some original sessions into parts because of minute gaps
    # (Dos_10 -> 4, Dos_7 -> 2); if the parts fell into different folds, data would leak.
    if groups is None:
        return make_groups(df, label_col=label_col)
    return df[label_col].astype(str) + "_" + df[groups].astype(str)


def assign_sessions_to_folds(df, groups, label_col="Label", n_splits=N_SPLITS, seed=None):
    """Assigns every session group to a fold (0 .. n_splits-1) and returns a {group: fold} dict.

    The sessions of each class are sorted from largest to smallest; each session goes to
    the fold with the fewest rows of that class. Ties are broken randomly with RANDOM_STATE.
    If seed is given, the session order is shuffled with that seed (fold assignment sensitivity).
    """
    rng = np.random.RandomState(RANDOM_STATE if seed is None else seed)
    fold_of_group = {}

    for label in df[label_col].unique():
        session_sizes = groups[df[label_col] == label].value_counts()
        if seed is not None:
            # Largest-first order gives the same folds for every seed; shuffling the order
            # makes the same greedy assignment produce different but still balanced folds.
            session_sizes = session_sizes.iloc[rng.permutation(len(session_sizes))]
        rows_in_fold = np.zeros(n_splits)

        for group_name, n_rows in session_sizes.items():
            emptiest = np.flatnonzero(rows_in_fold == rows_in_fold.min())
            chosen_fold = rng.choice(emptiest)
            fold_of_group[group_name] = chosen_fold
            rows_in_fold[chosen_fold] += n_rows

    return fold_of_group


def get_folds(df, label_col="Label", groups=None, n_splits=N_SPLITS, seed=None):
    """Returns the session-grouped fold split.

    A list of (train_idx, test_idx) pairs; indices are positional (for df.iloc).
    A session is never split between training and test.
    groups: None (make_groups) or the name of the session column (see group_names).
    n_splits: number of folds (e.g. 2 for an inner split). seed: see assign_sessions_to_folds.
    """
    # StratifiedGroupKFold left fold 1 without Bot and fold 0 without DDoS on this data.
    # Bot has 3 and DDoS 4 sessions, so sessions are balanced within each class instead:
    # every class appears in the test part of every fold.
    groups = group_names(df, label_col=label_col, groups=groups)
    fold_of_group = assign_sessions_to_folds(df, groups, label_col=label_col,
                                             n_splits=n_splits, seed=seed)
    fold_of_row = groups.map(fold_of_group).to_numpy()

    folds = []
    for fold_no in range(n_splits):
        test_idx = np.flatnonzero(fold_of_row == fold_no)
        train_idx = np.flatnonzero(fold_of_row != fold_no)
        folds.append((train_idx, test_idx))
    return folds


def get_random_folds(df, label_col="Label"):
    """Returns a random (class-stratified only) fold split that ignores sessions.

    Same (train_idx, test_idx) format as get_folds. Used only to show how much a
    random split inflates the score compared with the grouped split.
    """
    splitter = StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=RANDOM_STATE)

    folds = []
    for train_idx, test_idx in splitter.split(df, df[label_col]):
        folds.append((train_idx, test_idx))
    return folds


def print_fold_table(df, folds, label_col="Label", groups=None):
    """Prints the class counts and session counts in the TEST part of every fold.

    Used as a check: every class should appear in the test part of every fold. Returns the count table.
    groups: same meaning as in get_folds.
    """
    groups = group_names(df, label_col=label_col, groups=groups)
    counts = {}
    sessions = {}
    for fold_no, (train_idx, test_idx) in enumerate(folds):
        test_labels = df[label_col].iloc[test_idx]
        test_groups = groups.iloc[test_idx]
        counts["fold_" + str(fold_no)] = test_labels.value_counts()
        sessions["fold_" + str(fold_no)] = test_groups.groupby(test_labels).nunique()

    count_table = pd.DataFrame(counts).fillna(0).astype(int)
    session_table = pd.DataFrame(sessions).fillna(0).astype(int)
    print("Rows in the test part (class × fold):")
    print(count_table)
    print("Sessions in the test part (class × fold):")
    print(session_table)
    return count_table


def is_multiclass(y_true):
    """True if the target is the 5-class Label, False for another target such as label_binary."""
    return set(pd.unique(y_true)).issubset(CLASSES)


def class_list(y_true):
    """Fixed class order for the confusion matrix and F1: the 5 classes or binary (0, 1)."""
    if is_multiclass(y_true):
        return CLASSES
    return [0, 1]


def bot_ddos_confusion(y_true, y_pred):
    """Share of true Bot and DDoS rows predicted as the other class (0–1).

    (Bot→DDoS + DDoS→Bot) / (true Bot + true DDoS). NaN if the target is not 5-class.
    """
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    if not is_multiclass(y_true):
        return np.nan

    bot_as_ddos = np.sum((y_true == "Bot") & (y_pred == "DDoS"))
    ddos_as_bot = np.sum((y_true == "DDoS") & (y_pred == "Bot"))
    n_bot_ddos = np.sum((y_true == "Bot") | (y_true == "DDoS"))
    # v2 has no Bot; without true Bot rows the share has no meaning (NaN, not 0).
    if n_bot_ddos == 0 or not np.any(y_true == "Bot"):
        return np.nan
    return (bot_as_ddos + ddos_as_bot) / n_bot_ddos


def make_confusion(y_true, y_pred):
    """Returns the confusion matrix as a DataFrame (rows = true class, columns = prediction)."""
    labels = class_list(y_true)
    cm = confusion_matrix(y_true, y_pred, labels=labels)
    return pd.DataFrame(cm, index=labels, columns=labels)


def subset_macro_f1(y_true, y_pred, labels):
    """Mean F1 over the classes that actually occur in y_true.

    A class absent from the subset would otherwise count as F1 = 0 and lower the mean artificially.
    """
    present = []
    for label in labels:
        if np.any(y_true == label):
            present.append(label)
    if len(present) == 0:
        return np.nan
    return f1_score(y_true, y_pred, labels=present, average="macro", zero_division=0)


def compute_metrics(y_true, y_pred, broken):
    """Macro F1 on all / clean / broken rows, per-class recall and bot_ddos_confusion.

    broken: True/False per row (Protocol == 0). Returns a dict whose keys match the
    run_cv CSV columns. For a binary target the recalls and bot_ddos_confusion are NaN.
    """
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    broken = np.asarray(broken, dtype=bool)
    labels = class_list(y_true)

    # Every experiment is reported with three scores. subset_macro_f1 already averages only
    # the classes present in the subset. In the original data the clean subset contains only
    # Benign/Dos, so the result equals the former CLEAN_CLASSES restriction; in v2 all 4 classes count.
    clean_labels = labels

    metrics = {}
    metrics["macro_f1"] = subset_macro_f1(y_true, y_pred, labels)
    metrics["macro_f1_clean"] = subset_macro_f1(y_true[~broken], y_pred[~broken], clean_labels)
    metrics["macro_f1_broken"] = subset_macro_f1(y_true[broken], y_pred[broken], labels)

    recalls = recall_score(y_true, y_pred, labels=CLASSES, average=None, zero_division=0)
    for class_name, value in zip(CLASSES, recalls):
        # The recall of a class absent from y_true cannot be measured: NaN instead of 0,
        # otherwise it would read as "the model never found this class" (e.g. a Bot+DDoS-only subset).
        if is_multiclass(y_true) and np.any(y_true == class_name):
            metrics["recall_" + class_name] = value
        else:
            metrics["recall_" + class_name] = np.nan

    metrics["bot_ddos_confusion"] = bot_ddos_confusion(y_true, y_pred)
    return metrics


def drop_conflicts(train, feats, target="Label"):
    """Removes conflicting rows from the training fold and returns the remaining rows.

    Conflicting rows have identical values in the feats columns but different labels.
    All rows of such a value group are removed.
    """
    # Conflicts are removed from the training fold only, not in clean(); the test fold is
    # left unchanged, because such ambiguous flows also occur in practice.
    n_labels = train.groupby(feats, dropna=False)[target].transform("nunique")
    is_conflict = n_labels > 1
    return train[~is_conflict]


def folds_are_grouped(df, folds, label_col="Label", groups=None):
    """True ("grouped") if no session appears in both the training and the test part of a fold.

    Lets run_cv decide from the folds themselves whether to write "grouped" or "random" to the CSV.
    """
    groups = group_names(df, label_col=label_col, groups=groups)
    for train_idx, test_idx in folds:
        shared = set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])
        if len(shared) > 0:
            return False
    return True


def run_one_fold(pipe, df, feats, train_idx, test_idx, target):
    """One fold: drop conflicts from training, fit, predict on test. Returns (predictions, fit s, predict s)."""
    train = drop_conflicts(df.iloc[train_idx], feats, target)
    test = df.iloc[test_idx]

    # Samplers and scalers are inside the pipeline, so they are fitted on the training fold only.
    model = clone(pipe)
    start = time.perf_counter()
    model.fit(train[feats], train[target])
    fit_seconds = time.perf_counter() - start

    start = time.perf_counter()
    predictions = model.predict(test[feats])
    predict_seconds = time.perf_counter() - start

    print("  train:", len(train), "rows (conflicts removed:", len(train_idx) - len(train), ")",
          "| test:", len(test), "| fit:", round(fit_seconds, 1), "s")
    return predictions, fit_seconds, predict_seconds


def append_row(row, out_csv):
    """Appends a result row to out_csv; creates the file with a header if it does not exist."""
    write_header = not os.path.exists(out_csv)
    pd.DataFrame([row]).to_csv(out_csv, mode="a", header=write_header, index=False)
    print("Row appended to:", out_csv)


def run_cv(pipe, df, feats, out_csv, experiment, sampler, feature_set,
           folds=None, target="Label", note="", groups=None):
    """Runs one experiment over the folds and appends one row to out_csv.

    Macro F1 per fold → mean ± std; the other metrics come from the pooled OOF predictions.
    Returns (row dict, confusion matrix DataFrame, OOF prediction Series).
    groups: same meaning as in get_folds (None = make_groups; "session" in v2).
    """
    if folds is None:
        folds = get_folds(df, groups=groups)
    y_true = df[target].to_numpy()
    labels = class_list(y_true)
    oof = np.empty(len(df), dtype=object)
    fold_f1s = []
    fit_times = []
    predict_seconds_total = 0.0

    for fold_no, (train_idx, test_idx) in enumerate(folds):
        print("Fold", fold_no)
        predictions, fit_seconds, predict_seconds = run_one_fold(pipe, df, feats, train_idx, test_idx, target)
        oof[test_idx] = predictions
        fold_f1s.append(subset_macro_f1(y_true[test_idx], predictions, labels))
        fit_times.append(fit_seconds)
        predict_seconds_total += predict_seconds

    oof = oof.astype(y_true.dtype)
    metrics = compute_metrics(y_true, oof, df["broken"])
    row = {"experiment": experiment, "model": type(pipe.steps[-1][1]).__name__,
           "sampler": sampler, "feature_set": feature_set,
           "cv": "grouped" if folds_are_grouped(df, folds, groups=groups) else "random",
           "macro_f1_mean": np.mean(fold_f1s), "macro_f1_std": np.std(fold_f1s, ddof=1),
           "macro_f1_clean": metrics["macro_f1_clean"], "macro_f1_broken": metrics["macro_f1_broken"]}
    for class_name in CLASSES:
        row["recall_" + class_name] = metrics["recall_" + class_name]
    row["bot_ddos_confusion"] = metrics["bot_ddos_confusion"]
    row["fit_time_s"] = np.mean(fit_times)
    row["pred_ms_per_flow"] = predict_seconds_total / len(df) * 1000
    row["note"] = note

    print("Fold F1:", np.round(fold_f1s, 4), "→", round(row["macro_f1_mean"], 4), "±", round(row["macro_f1_std"], 4))
    append_row(row, out_csv)
    return row, make_confusion(y_true, oof), pd.Series(oof, index=df.index, name="oof_pred")
