"""Where the cells are. Needed for distance and speed features."""

from __future__ import annotations

import json
import os
from pathlib import Path

import numpy as np

DEFAULT = Path(__file__).resolve().parent.parent / "deploy/topology.json"


class Topology:
    def __init__(self, cells: dict[str, dict]):
        self.cells = cells
        self.ids = list(cells)
        self.index = {c: i for i, c in enumerate(self.ids)}
        xy = np.array([[c["x"], c["y"]] for c in cells.values()], float)
        self.distance = np.hypot(*(xy[:, None] - xy[None]).transpose(2, 0, 1))
        self.tac = np.array([c["tac"] for c in cells.values()])
        self.by_ip = {c["ip"]: k for k, c in cells.items() if c.get("ip")}

    @staticmethod
    def load(path=None) -> "Topology":
        path = path or os.environ.get("UETRUST_TOPOLOGY") or DEFAULT
        return Topology(json.loads(Path(path).read_text())["cells"])
