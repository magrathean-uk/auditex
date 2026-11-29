"""Synthetic tenant generator for the breach sweep proof (internal, never shipped, local files only).

The package builds offline replay samples with planted breach signals, benign look-alike traps and evidence gaps,
plus the labels a proof harness scores against. It has no network code and never imports ``tenant-bootstrap``.
"""
GENERATOR_VERSION = "1"
