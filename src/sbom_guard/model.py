"""Format-neutrales internes SBOM-Modell.

CycloneDX- und (spaeter) SPDX-Parser bilden auf dieses Modell ab, damit die
Regeln unabhaengig vom Eingangsformat arbeiten koennen.
"""

from __future__ import annotations

from pydantic import BaseModel, Field


class Hash(BaseModel):
    """Ein Hash-Wert einer Komponente, z. B. ``SHA-512``."""

    alg: str
    value: str


class License(BaseModel):
    """Lizenzangabe einer Komponente.

    ``spdx_id`` ist gesetzt, wenn die Lizenz als SPDX-Identifier vorliegt.
    ``name`` bzw. ``text`` erfassen Freitext-Angaben, die *nicht* konform sind.
    """

    spdx_id: str | None = None
    name: str | None = None
    text: str | None = None

    @property
    def is_spdx_id(self) -> bool:
        return bool(self.spdx_id)


def _norm_alg(alg: str) -> str:
    return alg.replace("-", "").upper()


class Component(BaseModel):
    """Eine Komponente (Dependency oder das primaere Produkt-Artefakt).

    ``hashes`` sind die komponenten-eigenen Hashes. ``distribution_hashes``
    sind die Hashes des *auslieferbaren* Artefakts, die TR-03183-2 in
    CycloneDX unter ``externalReferences[type="distribution"].hashes``
    verortet (siehe §8.2, Table 9). Nur letztere erfuellen die Anforderung
    „Hash value of the deployable component".
    """

    bom_ref: str | None = None
    type: str | None = None
    name: str
    version: str | None = None
    purl: str | None = None
    filename: str | None = None
    hashes: list[Hash] = Field(default_factory=list)
    distribution_hashes: list[Hash] = Field(default_factory=list)
    licenses: list[License] = Field(default_factory=list)
    properties: dict[str, str] = Field(default_factory=dict)

    def hash_by_alg(self, alg: str) -> Hash | None:
        """Komponenten-eigener Hash mit dem gegebenen Algorithmus."""
        target = _norm_alg(alg)
        for h in self.hashes:
            if _norm_alg(h.alg) == target:
                return h
        return None

    def deployable_hash_by_alg(self, alg: str) -> Hash | None:
        """Hash des auslieferbaren Artefakts (distribution externalReference)."""
        target = _norm_alg(alg)
        for h in self.distribution_hashes:
            if _norm_alg(h.alg) == target:
                return h
        return None


class Bom(BaseModel):
    """Das gesamte SBOM als internes Modell."""

    spec: str
    spec_version: str
    primary_component: Component | None = None
    components: list[Component] = Field(default_factory=list)
