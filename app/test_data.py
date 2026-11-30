"""Ready-made test data for the demo (WP-R6, step 2).

The list of presets lives in app/test_data.json. Mininet files are shared on Drive and copied
by hand to data/mininet/ (git-ignored), so a preset can be missing; the demo then shows it as
"not available yet" instead of failing.
"""
import hashlib
import json
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
PRESETS_PATH = ROOT / "app" / "test_data.json"
CHECK_SHA256 = True                 # compare a file with its expected hash before using it
HASH_CHUNK_BYTES = 1024 * 1024
UPLOAD_ID = "upload"
SINGLE_ID = "mininet_single"        # preset made of one recording per scenario (Faz 7)
SCENARIOS_KEY = "scenarios"
LABEL_COLUMN = "Label"

_hash_cache = {}                    # path -> sha256, so a file is hashed once per run


def load_presets():
    """Reads app/test_data.json and returns the list of presets (one dict each)."""
    return json.loads(PRESETS_PATH.read_text(encoding="utf-8"))


def preset_path(preset, model_name):
    """Returns the file path of a preset for one model, or None (upload preset).

    The dataset sample depends on the model (v1 and v2 have different sample files).
    """
    if "path_by_model" in preset:
        relative = preset["path_by_model"].get(model_name)
    else:
        relative = preset.get("path")
    if relative is None:
        return None
    return ROOT / relative


def file_sha256(path):
    """Returns the SHA-256 of a file, computed once and then taken from the cache."""
    key = str(path)
    if key not in _hash_cache:
        digest = hashlib.sha256()
        with open(path, "rb") as f:
            chunk = f.read(HASH_CHUNK_BYTES)
            while chunk:
                digest.update(chunk)
                chunk = f.read(HASH_CHUNK_BYTES)
        _hash_cache[key] = digest.hexdigest()
    return _hash_cache[key]


def file_status(path, expected_sha256):
    """Status of one file: "missing", "hash_mismatch" or "ok"."""
    if path is None or not path.exists():
        return "missing"
    if CHECK_SHA256 and expected_sha256 and file_sha256(path) != expected_sha256:
        return "hash_mismatch"
    return "ok"


def scenario_path(scenario):
    """Absolute path of one single-scenario recording."""
    return ROOT / scenario["file"]


def scenario_status(scenario):
    """Status of one single-scenario recording: "missing", "hash_mismatch" or "ok"."""
    return file_status(scenario_path(scenario), scenario.get("sha256"))


def scenarios_availability(preset):
    """A preset made of single-scenario recordings is usable only when all of them are.

    Returns (path of the first file that is not ok, or None; status).
    """
    for scenario in preset[SCENARIOS_KEY]:
        status = scenario_status(scenario)
        if status != "ok":
            return scenario_path(scenario), status
    return None, "ok"


def read_scenario(scenario):
    """Reads one single-scenario recording and gives every flow the scenario's class.

    The CSV says "No Label"; the recording contained only this scenario's traffic, so its class is the true
    label of every flow. The label is set in memory only, the file on disk is not changed.
    """
    df = pd.read_csv(scenario_path(scenario), low_memory=False)
    df.columns = df.columns.str.strip()
    df[LABEL_COLUMN] = scenario["expected"]
    return df


def availability(preset, model_name):
    """Says whether a preset can be used for a model.

    Returns (path, status): status is "upload", "missing", "hash_mismatch" or "ok".
    """
    if preset["id"] == UPLOAD_ID:
        return None, "upload"
    if SCENARIOS_KEY in preset:
        return scenarios_availability(preset)
    path = preset_path(preset, model_name)
    if path is None or not path.exists():
        return path, "missing"
    if CHECK_SHA256 and preset.get("sha256"):
        if file_sha256(path) != preset["sha256"]:
            return path, "hash_mismatch"
    return path, "ok"


def read_preset(preset, model_name):
    """Reads the CSV of an available preset and returns it as a dataframe (column names stripped)."""
    path, status = availability(preset, model_name)
    if status != "ok":
        raise FileNotFoundError(f"preset {preset['id']} is not available for {model_name}: {status}")
    df = pd.read_csv(path, low_memory=False)
    df.columns = df.columns.str.strip()
    return df
