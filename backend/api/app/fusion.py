"""Says when the scored checks disagree with each other."""

from collections.abc import Mapping

from backend.api.app.models import RiskLevel

_ORDER = (RiskLevel.LOW, RiskLevel.MODERATE, RiskLevel.HIGH, RiskLevel.CRITICAL)
# Results this many levels apart are reported as a disagreement between modules.
_DISAGREEMENT_LEVELS = 2


def disagreement_note(levels: Mapping[str, RiskLevel]) -> str | None:
    """Say when modules that reached a result are at least two levels apart.

    The overall level is never below the strongest one, so a quiet check can't hide a loud one.
    This makes the conflict visible for the person reviewing the case.
    """
    known = {name: level for name, level in levels.items() if level is not RiskLevel.INCONCLUSIVE}
    if len(known) < 2:
        return None
    lowest = min(known, key=lambda name: _ORDER.index(known[name]))
    highest = max(known, key=lambda name: _ORDER.index(known[name]))
    if _ORDER.index(known[highest]) - _ORDER.index(known[lowest]) < _DISAGREEMENT_LEVELS:
        return None
    return (
        f"The checks disagree: {highest} found {known[highest].value} risk, and {lowest} found "
        f"{known[lowest].value}. The overall level is at least as high as the stronger one, so please review both."
    )
