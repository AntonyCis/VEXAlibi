"""Registro de reglas activas en v0.1."""

from __future__ import annotations

from vexalibi.rules.base import Rule
from vexalibi.rules.disputada import DisputadaRule
from vexalibi.rules.sin_razon import SinRazonRule


def default_rules() -> list[Rule]:
    """Solo se activan los dos veredictos de v0.1.

    ``respaldada`` y ``retirada`` están reservadas en el enum y se añadirán como
    reglas nuevas sin tocar proveedores ni el modelo de reporte.
    """

    return [SinRazonRule(), DisputadaRule()]
