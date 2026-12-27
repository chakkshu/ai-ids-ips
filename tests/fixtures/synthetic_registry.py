"""Sealed synthetic model and replay-bundle builders for the test suite.

These helpers reuse the existing ``ml.train_model.smoke_test`` generator on the
tracked TEST_ONLY CICIDS-shaped fixture and mirror the saved contracts of the
locally trained ``cicids-80k-no-port`` model. They never read or write the real
``ml/registry/`` or ``artifacts/processed/`` trees, so CI runners without the
gitignored trained artifacts exercise the same pipeline behaviour.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import patch

import joblib
import pandas as pd

from capture.flow_meter import NO_PORT_VARIANT
from ml.memory import MemoryGuard
from ml.registry import store
from ml.schema import features_for_variant
from ml.train_model import smoke_test

TEST_MODEL_VERSION = "cicids-80k-no-port"

# Mirrors ``metrics.json["low_support_classes"]`` of the real active model so
# rare-class gating assertions remain identical on machines without it.
TEST_LOW_SUPPORT_CLASSES = (
    "Heartbleed",
    "Infiltration",
    "Web Attack - SQL Injection",
)


def build_synthetic_active_model(root: Path, work_dir: Path) -> Path:
    """Stage, seal with SHA-256 checksums, and promote a tiny no-port model."""

    # The fixture trains 194 synthetic rows with 25 trees (<50 MB RSS). Relax
    # only the advisory RAM floor so low-RAM developer machines can build it;
    # real preprocessing/training keeps its 0.5 GB guard.
    with patch.object(MemoryGuard, "check", lambda _self: None):
        result = smoke_test(
            root, work_dir, n_iter=1, cv_folds=2, feature_variant=NO_PORT_VARIANT
        )
    staged = result.staging_dir
    metrics_path = staged / "metrics.json"
    metrics = json.loads(metrics_path.read_text(encoding="utf-8"))
    metrics["low_support_classes"] = list(TEST_LOW_SUPPORT_CLASSES)
    metrics_path.write_text(
        json.dumps(metrics, indent=2, sort_keys=True), encoding="utf-8"
    )

    # Restage under the deterministic version name with freshly computed
    # checksums, then promote through the real registry lifecycle.
    artifacts = {name: staged / name for name in store.REQUIRED_ARTIFACTS}
    metadata = store.read_metadata(result.version, root, area="staging")
    store.stage_version(TEST_MODEL_VERSION, artifacts, metadata, root)
    store.promote_version(TEST_MODEL_VERSION, root)
    return root


def build_synthetic_replay_bundle(root: Path, feature_names: list[str]) -> Path:
    """Write a tiny held-out dataset bundle matching the saved feature contract."""

    assert feature_names == list(features_for_variant(NO_PORT_VARIANT))
    root.mkdir(parents=True, exist_ok=True)
    columns = [*feature_names, "Destination Port"]
    row_count = 6
    data = {
        name: [float(index + offset) for index in range(row_count)]
        for offset, name in enumerate(columns)
    }
    bundle: dict[str, Any] = {
        "features": pd.DataFrame(data, columns=columns),
        "labels": pd.Series(["BENIGN"] * row_count, name="Label"),
    }
    joblib.dump(bundle, root / "dataset.joblib")
    (root / "split_indices.json").write_text(
        json.dumps({"train": [0, 1], "validation": [2], "test": [3, 4, 5]}),
        encoding="utf-8",
    )
    return root
