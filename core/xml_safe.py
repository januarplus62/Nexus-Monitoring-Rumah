"""Entity-free XML parsing for data from the network (RSS feeds, BMKG CAP/nowcast, ONVIF SOAP).

A byte search for "<!ENTITY" misses documents in another encoding (UTF-16 has a NUL byte between the characters),
so the check is done by expat itself, which decodes the document exactly as the real parse will: any entity
declaration (internal, external or unparsed) stops the scan before an entity is ever expanded. The document is
parsed only after that.
"""
from __future__ import annotations

import pyexpat
import xml.etree.ElementTree as ET  # nosec B405 - only used after the entity scan below


class EntityDeclared(ValueError):
    """The document declares an entity (refused: entity expansion attacks)."""


def _refuse(*_args) -> None:
    raise EntityDeclared("XML declares an entity")


def check_no_entities(data: bytes | str) -> None:
    """Raise EntityDeclared if the document declares any entity. Malformed XML is left to the real parser."""
    p = pyexpat.ParserCreate()
    p.EntityDeclHandler = _refuse
    p.UnparsedEntityDeclHandler = _refuse
    p.ExternalEntityRefHandler = _refuse
    try:
        p.Parse(data, True)
    except pyexpat.ExpatError:
        pass


def fromstring(data: bytes | str) -> ET.Element:
    """ET.fromstring after check_no_entities. Raises EntityDeclared or ET.ParseError."""
    check_no_entities(data)
    return ET.fromstring(data)  # nosec B314 - no entity declarations (checked above)
