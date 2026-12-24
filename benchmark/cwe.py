"""CWE families from the official MITRE CWE catalog, for the relevance check in decisions D17.

A CWE's family is the CWE itself plus all its ancestors through ChildOf relations in the Research
view (CWE-1000), leaving out Pillars: a Pillar such as CWE-693 or CWE-284 spans unrelated
weaknesses. Two CWEs are related when their families overlap (same CWE, ancestor, or a shared
non-Pillar ancestor). Categories and unknown ids have only themselves as family.

The catalog (https://cwe.mitre.org/data/xml/cwec_latest.xml.zip) is downloaded once into
$AUTHGUARD_CACHE/cwe/; its version and SHA-256 are recorded with the scores.
"""

from __future__ import annotations

import hashlib
import io
import re
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from functools import cache
from pathlib import Path

from worktrees import cache_dir

CATALOG_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
CWE_RE = re.compile(r"CWE-(\d+)")


class Catalog:
    def __init__(self) -> None:
        path = cache_dir() / "cwe" / "cwec_latest.xml.zip"
        if not path.is_file():
            path.parent.mkdir(parents=True, exist_ok=True)
            with urllib.request.urlopen(CATALOG_URL, timeout=180) as response:
                path.write_bytes(response.read())
        data = path.read_bytes()
        self.sha256 = hashlib.sha256(data).hexdigest()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            name = next(n for n in archive.namelist() if n.endswith(".xml"))
            root = ET.fromstring(archive.read(name))
        ns = {"c": root.tag.split("}")[0].strip("{")}
        self.version = f"{root.get('Name', 'CWE')} {root.get('Version', '?')}"
        self.parents: dict[int, set[int]] = {}
        self.abstraction: dict[int, str] = {}
        self.names: dict[int, str] = {}
        for weakness in root.iterfind(".//c:Weaknesses/c:Weakness", ns):
            wid = int(weakness.get("ID"))
            self.abstraction[wid] = weakness.get("Abstraction", "")
            self.names[wid] = weakness.get("Name", "")
            self.parents[wid] = {
                int(rel.get("CWE_ID"))
                for rel in weakness.iterfind("c:Related_Weaknesses/c:Related_Weakness", ns)
                if rel.get("Nature") == "ChildOf" and rel.get("View_ID") == "1000"
            }

    @cache
    def family(self, cwe: int) -> frozenset[int]:
        seen, todo = {cwe}, [cwe]
        while todo:
            for parent in self.parents.get(todo.pop(), ()):
                if parent not in seen:
                    seen.add(parent)
                    todo.append(parent)
        return frozenset(c for c in seen if c == cwe or self.abstraction.get(c) != "Pillar")

    def related(self, a: set[int], b: set[int]) -> bool:
        return any(self.family(x) & self.family(y) for x in a for y in b)


def cwe_ids(values) -> set[int]:
    """CWE numbers from strings like 'CWE-89', 'CWE-89: SQL Injection', '89' or ints; 0 and negatives dropped."""
    if values is None:
        return set()
    if isinstance(values, (str, int)):
        values = [values]
    out = set()
    for value in values:
        text = str(value)
        found = CWE_RE.findall(text) or ([text] if text.strip().lstrip("-").isdigit() else [])
        out |= {int(n) for n in found if int(n) > 0}
    return out
