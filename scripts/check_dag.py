#!/usr/bin/env python3
"""
DAG boundary checker for dify_brain modules.

Layer order (lower index = lower layer, cannot import from higher):
  0: util
  1: observe
  2: replay
  3: proof
  4: policy
  5: executor
  6: serve

Scans each module for calls to functions defined only in higher-layer modules
and reports violations. Run before any pipeline execution to catch structural
bugs before they surface as runtime NameErrors.
"""
import ast
import re
import sys
from pathlib import Path

BRAIN = Path(__file__).resolve().parent.parent / "dify_brain"

LAYERS = ["util", "observe", "replay", "proof", "policy", "executor", "serve"]


def extract_defs(source: str) -> set[str]:
    """Return all top-level function and class names defined in source."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names.add(node.name)
    return names


def extract_calls(source: str) -> set[str]:
    """Return bare Name-style call targets NOT covered by a local import in the same function."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return set()
    names = set()
    for fn_node in ast.walk(tree):
        if not isinstance(fn_node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Collect names imported locally inside this function
        local_imports: set[str] = set()
        for node in ast.walk(fn_node):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                for alias in node.names:
                    local_imports.add(alias.asname or alias.name.split(".")[-1])
        # Collect calls not covered by a local import
        for node in ast.walk(fn_node):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id not in local_imports:
                    names.add(node.func.id)
    return names


def load_module(name: str) -> str:
    path = BRAIN / f"{name}.py"
    if not path.exists():
        return ""
    return path.read_text()


def main():
    # Build: {layer_name: set_of_defined_functions}
    defs: dict[str, set[str]] = {}
    for mod in LAYERS:
        src = load_module(mod)
        defs[mod] = extract_defs(src)

    violations = []

    for idx, mod in enumerate(LAYERS):
        src = load_module(mod)
        if not src:
            continue
        calls = extract_calls(src)
        own_defs = defs[mod]

        # Functions defined only in higher-layer modules
        for higher_idx in range(idx + 1, len(LAYERS)):
            higher_mod = LAYERS[higher_idx]
            higher_defs = defs[higher_mod]

            # Candidates: called in this module, defined in higher module,
            # NOT also defined in this or any lower module
            lower_defs = set()
            for li in range(idx + 1):
                lower_defs |= defs[LAYERS[li]]

            for fn in sorted(calls & higher_defs - lower_defs - own_defs):
                # Confirm it's actually only in higher modules (not shadowed lower)
                defined_lower = any(fn in defs[LAYERS[li]] for li in range(idx + 1))
                if not defined_lower:
                    violations.append((mod, higher_mod, fn))

    if not violations:
        print("OK — no DAG boundary violations found")
        return 0

    print(f"FAIL — {len(violations)} DAG boundary violation(s):\n")
    by_caller: dict[str, list] = {}
    for caller, definer, fn in violations:
        by_caller.setdefault(caller, []).append((definer, fn))
    for caller, items in sorted(by_caller.items()):
        caller_layer = LAYERS.index(caller)
        for definer, fn in items:
            definer_layer = LAYERS.index(definer)
            print(
                f"  [{caller_layer}]{caller}.py  calls  `{fn}`"
                f"  defined in  [{definer_layer}]{definer}.py"
            )
    print(f"\nFix: move these functions to util.py (or a layer ≤ the caller).")
    return 1


if __name__ == "__main__":
    sys.exit(main())
