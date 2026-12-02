"""Gemeinsame Pruefung einer Ersteller-Angabe (``manufacturer``).

Wird von ``TR-SBOM-CREATOR`` (§5.2.1) und ``TR-COMP-CREATOR`` (§5.2.2)
genutzt. Beide Felder haben denselben Wortlaut: E-Mail-Adresse der erstellenden
Stelle; ist keine verfuegbar, MUSS es eine URL sein. In CycloneDX 1.6 liegt
die Angabe in ``manufacturer.contact[].email`` bzw. ``manufacturer.url``
(§8.2, Table 8/9).

Dies ist ein Hilfsmodul ohne Regel-Registrierung.
"""

from __future__ import annotations

import re
from urllib.parse import urlparse

from sbom_guard.model import Manufacturer

_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def is_email(value: str) -> bool:
    return bool(_EMAIL.match(value.strip()))


def is_url(value: str) -> bool:
    """Absolute URL mit Schema und Host (z. B. ``https://example.org``)."""
    text = value.strip()
    parsed = urlparse(text)
    return bool(parsed.scheme) and bool(parsed.netloc) and " " not in text


def creator_problem(manufacturer: Manufacturer | None) -> str | None:
    """Beschreibt, warum die Ersteller-Angabe nicht genuegt; ``None`` wenn sie genuegt.

    Genuegt: mindestens eine wohlgeformte E-Mail-Adresse, ersatzweise mindestens
    eine absolute URL. Sind beide vorhanden, ist das zulaessig (der Normtext
    verbietet es nicht; das ``XOR`` der Mapping-Tabelle folgt aus "falls keine
    E-Mail verfuegbar ist, dann URL").
    """
    if manufacturer is None:
        return "fehlt"
    if any(is_email(e) for e in manufacturer.emails):
        return None
    if any(is_url(u) for u in manufacturer.urls):
        return None
    if manufacturer.emails or manufacturer.urls:
        return "enthaelt weder eine gueltige E-Mail-Adresse noch eine gueltige URL"
    return "enthaelt weder E-Mail-Adresse (contact[].email) noch URL (url)"
