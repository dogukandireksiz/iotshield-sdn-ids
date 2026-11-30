"""Derived ratio features.

The ratios are computed only from timing columns (F_TIMING / TIMING_COLS).
"""
# +1 is added to every denominator, so rows with zero duration or zero packet count do not cause division by zero.
DENOMINATOR_OFFSET = 1

# Names of the new columns; Set F = F_TIMING + DERIVED_COLS.
DERIVED_COLS = [
    "iat_per_duration",
    "idle_share",
    "active_idle_ratio",
    "iat_spread",
    "fwd_iat_share",
    "pkt_ratio",
]


def add_ratio_features(df):
    """Adds the six ratio features to a copy of df and returns the copy.

    The input must be the output of clean() (negative duration/IAT values clipped to 0).
    Added columns: DERIVED_COLS.
    """
    df = df.copy()
    duration = df["Flow Duration"] + DENOMINATOR_OFFSET

    # Mean inter-arrival time as a fraction of the flow duration.
    df["iat_per_duration"] = df["Flow IAT Mean"] / duration
    # Fraction of the flow spent idle.
    df["idle_share"] = df["Idle Mean"] / duration
    # Ratio of active time to idle time.
    df["active_idle_ratio"] = df["Active Mean"] / (df["Idle Mean"] + DENOMINATOR_OFFSET)
    # Spread of inter-arrival times (max - min); no division.
    df["iat_spread"] = df["Flow IAT Max"] - df["Flow IAT Min"]
    # Total forward inter-arrival time as a fraction of the flow duration.
    df["fwd_iat_share"] = df["Fwd IAT Tot"] / duration
    # Ratio of forward to backward packet counts.
    df["pkt_ratio"] = df["Tot Fwd Pkts"] / (df["Tot Bwd Pkts"] + DENOMINATOR_OFFSET)
    return df
