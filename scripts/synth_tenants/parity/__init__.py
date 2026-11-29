"""The parity tenant family: one tenant model per (seed, index), drawn from vector pools, defaults and mutators.

Internal and unshipped. Local files only: no network, Google, Graph or tenant-bootstrap imports. Section builders for
the individual providers live in sibling modules (``m365_*.py``, ``gws_*.py``) and register themselves with
``model.REGISTRY``; ``model.load_builders`` imports whichever of them exist.
"""
PARITY_VERSION = "1"
