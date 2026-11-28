"""Pure-Python scoring of an exported LightGBM binary model (``booster.dump_model()``), so the app needs no LightGBM.

Only numerical splits are supported (the HTML model has no categorical features). Missing values follow LightGBM: with
``missing_type`` NaN a NaN takes the default side, with Zero a zero does. Parity with LightGBM is tested in
tests/html_detection/test_trees.py.
"""

from __future__ import annotations

import math
from typing import Any


class Forest:
    def __init__(self, dump: dict[str, Any]) -> None:
        if dump.get("objective", "").split(" ")[0] not in ("binary", "cross_entropy"):
            raise ValueError(f"Only binary models are supported, not {dump.get('objective')!r}.")
        self.trees = [tree["tree_structure"] for tree in dump["tree_info"]]
        self.feature_names = dump.get("feature_names", [])
        for tree in self.trees:
            self._check(tree)

    def _check(self, node: dict[str, Any]) -> None:
        if "leaf_value" in node:
            return
        if node.get("decision_type") != "<=":
            raise ValueError(f"Unsupported split {node.get('decision_type')!r}.")
        self._check(node["left_child"])
        self._check(node["right_child"])

    @staticmethod
    def _leaf(node: dict[str, Any], row: list[float]) -> float:
        while "leaf_value" not in node:
            value = row[node["split_feature"]]
            missing = node.get("missing_type", "None")
            if (missing == "NaN" and math.isnan(value)) or (missing == "Zero" and abs(value) <= 1e-35):
                go_left = bool(node.get("default_left", True))
            else:
                go_left = (0.0 if math.isnan(value) else value) <= node["threshold"]
            node = node["left_child"] if go_left else node["right_child"]
        return float(node["leaf_value"])

    def raw(self, row: list[float]) -> float:
        return sum(self._leaf(tree, row) for tree in self.trees)

    def probability(self, row: list[float]) -> float:
        return 1.0 / (1.0 + math.exp(-self.raw(row)))
