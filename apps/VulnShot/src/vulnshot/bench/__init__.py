"""Regression checks, split out of the former 1062-line ``regression.py``.

Modules:
    assets    fixture paths + skip allowlist (single source of truth)
    shell     subprocess helper shared by every check
    core      probe / verify --source / gate word fallback / bake stub
    ag3       label opacity, word boxes, degrade, live secp RPC
    link      single-run source image, manifest probe reuse, panel region
    baseline  T12 perceptual hash + known-good SHA comparison

``vulnshot.regression`` is the CLI facade and re-exports every public name, so
``from vulnshot.regression import run_functional_checks`` keeps working.
"""
