#!/usr/bin/env python3
"""Code Review Agent - Automated code review."""

import ast, sys, json
from pathlib import Path
from dataclasses import dataclass, field
from enum import Enum

class Severity(Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"

@dataclass
class Finding:
    file: str
    line: int
    severity: Severity
    rule: str
    message: str

class ReviewAgent:
    def __init__(self):
        self.findings = []

    def review_file(self, path: str) -> list:
        p = Path(path)
        if p.suffix == ".py":
            return self._review_python(p)
        elif p.suffix in (".js", ".ts"):
            return self._review_js(p)
        return []

    def review_dir(self, directory: str) -> list:
        self.findings = []
        for f in Path(directory).rglob("*"):
            if f.suffix in (".py", ".js", ".ts") and f.is_file():
                self.findings.extend(self.review_file(str(f)))
        return self.findings

    def _review_python(self, path: Path) -> list:
        findings = []
        try:
            source = path.read_text()
            tree = ast.parse(source, filename=str(path))

            for node in ast.walk(tree):
                # Check for bare except
                if isinstance(node, ast.ExceptHandler) and node.type is None:
                    findings.append(Finding(str(path), node.lineno, Severity.WARNING,
                        "bare-except", "Avoid bare except clauses"))

                # Check for eval/exec
                if isinstance(node, ast.Call):
                    if hasattr(node.func, 'id') and node.func.id in ('eval', 'exec'):
                        findings.append(Finding(str(path), node.lineno, Severity.CRITICAL,
                            "dangerous-func", f"Use of {node.func.id}() is dangerous"))

                # Check for hardcoded secrets
                if isinstance(node, ast.Assign):
                    for target in node.targets:
                        if hasattr(target, 'id'):
                            name = target.id.lower()
                            if any(kw in name for kw in ['password', 'secret', 'token', 'key']):
                                if isinstance(node.value, (ast.Constant, ast.Str)):
                                    findings.append(Finding(str(path), node.lineno, Severity.CRITICAL,
                                        "hardcoded-secret", f"Possible hardcoded secret: {target.id}"))

                # Check for SQL injection
                if isinstance(node, ast.Call) and hasattr(node.func, 'attr'):
                    if node.func.attr in ('execute', 'raw'):
                        for arg in node.args:
                            if isinstance(arg, ast.JoinedStr):
                                findings.append(Finding(str(path), node.lineno, Severity.ERROR,
                                    "sql-injection", "Possible SQL injection via f-string"))

        except SyntaxError as e:
            findings.append(Finding(str(path), e.lineno or 0, Severity.ERROR,
                "syntax-error", str(e)))
        return findings

    def _review_js(self, path: Path) -> list:
        return []

    def report(self) -> dict:
        by_severity = {}
        for f in self.findings:
            sev = f.severity.value
            by_severity[sev] = by_severity.get(sev, 0) + 1
        return {"total": len(self.findings), "by_severity": by_severity}

def main():
    if len(sys.argv) < 3:
        print("Usage: python main.py review <dir>")
        sys.exit(1)
    agent = ReviewAgent()
    findings = agent.review_dir(sys.argv[2])
    report = agent.report()
    print(json.dumps(report, indent=2))
    for f in findings:
        print(f"  [{f.severity.value}] {f.file}:{f.line} - {f.message}")

if __name__ == "__main__":
    main()
