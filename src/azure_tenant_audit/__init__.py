"""Portable Microsoft tenant audit toolkit."""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .cli import main

__all__ = ["main"]


def __getattr__(name: str):
    # Keep the public function itself, including its signature and CLI guard.
    if name == "main":
        from .cli import main

        return main
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
