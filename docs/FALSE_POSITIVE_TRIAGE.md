# False-positive triage

Faedra's false-positive triage engine is deterministic and offline. It flags weak-signal patterns such as missing security headers, cookie attribute observations, technology banners, unproven management endpoints, and generic server errors.

The output is a review priority, not a verdict. A high review score does not mean a finding is false; a low score does not mean it is true. The engine never changes finding status or severity and never auto-dismisses findings. Review the affected asset, exact URL/path, response metadata, evidence provenance, scope authorization, and demonstrated impact before preparing a disclosure.

Evidence completeness, evidence integrity, confidence, severity, and exploitability are distinct dimensions. A matching hash establishes byte consistency relative to the supplied digest, not source authenticity. No target-side verification is performed by this engine.
