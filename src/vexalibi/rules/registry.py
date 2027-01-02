"""Registro de reglas activas en v0.3."""

from __future__ import annotations

from vexalibi.rules.base import Rule
from vexalibi.rules.disputada import DisputadaRule
from vexalibi.rules.respaldada import RespaldadaRule
from vexalibi.rules.retirada import RetiradaRule
from vexalibi.rules.sin_razon import SinRazonRule


def default_rules() -> list[Rule]:
    """Reglas activas de VEXAlibi v0.3."""

    return [
        SinRazonRule(),
        DisputadaRule(),
        RespaldadaRule(),
        RetiradaRule(),
    ]
