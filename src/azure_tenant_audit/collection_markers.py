"""Evidence markers shared by the projection, the value rules and the rule-only assessment.

EvidenceRead is an internal adapter contract, not a persisted JSON envelope. It is defined
ahead of use: no adapter carries it yet, and the projections keep their existing markers until
they adopt it. Adapters must derive its state for the particular required read and scope, never infer a
complete read from a present value alone. Consumers apply their own quantifier,
precedence and freshness requirements; this type does not decide a verdict.
"""

from dataclasses import dataclass
from typing import Literal

NOT_COLLECTED = {"collection_status": "not_collected"}

ReadState = Literal[
    "absent", "denied", "truncated", "malformed", "complete_empty",
    "complete_valid", "before_change",
]


@dataclass(frozen=True)
class EvidenceRead:
    """State, scope and observation time of one read, carried alongside its value.

    ``scope`` identifies the actual read and population, not an assumed wider
    scope. ``observed_at`` is the source observation timestamp, or None when
    unavailable; consumers must withhold decisions that need an unknown time.
    Before-change means the old representation cannot establish this read's
    state; use established legacy semantics only where they prove eligibility.
    The value itself stays in the existing projection, not in this metadata.
    """

    state: ReadState
    scope: str
    observed_at: str | None
