"""Parse a bounded subset of scanner JSON. Never evaluate code or open reported paths."""

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

MAX_BYTES = 2_000_000
MAX_ROWS = 1000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def read_json(path: Path):
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES, "input exceeds 2 MB")
    try:
        data = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_pairs)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid or ambiguous JSON") from exc
    return data, hashlib.sha256(raw).hexdigest()


def token(value, pattern=r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,99}"):
    require(isinstance(value, str) and re.fullmatch(pattern, value), "invalid identifier")
    return value


def rows(data, key):
    require(isinstance(data, dict) and isinstance(data.get(key), list), f"expected {key} list")
    require(len(data[key]) <= MAX_ROWS, "too many records")
    require(all(isinstance(row, dict) for row in data[key]), "expected objects")
    return data[key]


@dataclass(frozen=True)
class Finding:
    source: str
    rule: str
    location: str
    severity: str
    fixes: tuple[str, ...] = ()

    @property
    def key(self):
        return f"{self.source}:{self.rule}:{self.location}"


def bandit(data):
    results = rows(data, "results")
    require(data.get("errors") == [], "Bandit coverage incomplete or errors field missing")
    for item in results:
        rule = token(item.get("test_id"), r"B[0-9]{3}")
        severity = item.get("issue_severity")
        require(severity in ("LOW", "MEDIUM", "HIGH", "UNDEFINED"), "invalid severity")
        line = item.get("line_number")
        require(type(line) is int and 0 < line <= 10_000_000, "invalid line number")
        path = item.get("filename")
        require(isinstance(path, str), "filename missing")
        path = path.replace("\\", "/").removeprefix("./")
        token(path, r"[a-zA-Z0-9_.-][a-zA-Z0-9_./-]{0,199}")
        require(not {"", ".", ".."}.intersection(path.split("/")), "relative file required")
        yield Finding("bandit", rule, f"{path}:{line}", severity)


def audit(data):
    if isinstance(data, list):
        data = {"dependencies": data}
    for dep in rows(data, "dependencies"):
        require("skip_reason" not in dep, "pip-audit skipped a dependency")
        name, version = token(dep.get("name")), token(dep.get("version"))
        for vuln in rows(dep, "vulns"):
            rule = token(vuln.get("id"))
            fixes = vuln.get("fix_versions")
            require(isinstance(fixes, list) and len(fixes) <= 30, "invalid fix versions")
            yield Finding("pip-audit", rule, f"{name}@{version}", "UNKNOWN",
                          tuple(sorted({token(v) for v in fixes})))


def collect(sast, sca):
    unique = {}
    count = 0
    for findings in (bandit(sast), audit(sca)):
        for f in findings:
            count += 1
            require(count <= MAX_ROWS, "too many findings")
            require(unique.setdefault(f.key, f) == f, "conflicting duplicate finding")
    return unique, count


def context(data):
    require(isinstance(data, dict) and set(data) == {"asset", "assessments"},
            "expected asset and assessments")
    token(data["asset"])
    ratings = data["assessments"]
    require(isinstance(ratings, dict) and len(ratings) <= MAX_ROWS, "invalid assessments")
    for rating in ratings.values():
        require(isinstance(rating, dict) and set(rating) == {"likelihood", "impact", "basis"},
                "each assessment needs likelihood, impact and basis")
        for field in ("likelihood", "impact"):
            n = rating[field]
            require(type(n) is int and 1 <= n <= 3, "use integers from 1 to 3")
        basis = rating["basis"]
        require(isinstance(basis, str) and 12 <= len(basis.strip()) <= 300
                and basis.isprintable(), "use one short sentence to justify each rating")
    return data
