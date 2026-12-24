# Next target: the CE fix guide's local reader on a laptop

Recorded on 24 December 2026. It replaces issue #233, and it is not started.

The CE fix guide prototype works offline on its own. Its optional local reader has so far only been
run on a research GPU. The question is whether it is usable on an ordinary Apple silicon laptop.

The prototype is separate from this repository, and from `auditex explain`, whose measured times are
in the [local answer guide](../guides/local-answer.md#how-fast-it-is).

## Acceptance

1. The reader runs on the laptop with the same model files and the same decision rules, with no change
   to the guide page.
2. Peak memory stays under 16 GB with normal apps open, enforced by a hard stop.
3. A fixed sample of 100 synthetic cases gives the same answers as the reference run, with every
   mismatch listed.
4. Time per answer is reported, including the worst case.

Use synthetic data only. The reader stays experimental whatever the result.
