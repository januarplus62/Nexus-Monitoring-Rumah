"""Entity declarations are refused in every encoding (scan finding 7)."""
import pytest

from cameras.onvif_manager import OnvifError, parse_xml
from core import xml_safe
from news.feeds import FeedError, parse_feed
from weather.providers import ProviderError, safe_xml

BOMB = ('<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE rss [<!ENTITY a "aaaaaaaaaa">'
        '<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">]><rss><channel><title>&b;</title></channel></rss>')
FEED = ('<?xml version="1.0" encoding="UTF-16"?><rss version="2.0"><channel><title>Berita</title>'
        '<item><title>Judul satu</title><link>https://contoh.id/a</link></item></channel></rss>')


@pytest.mark.parametrize("encoding", ["UTF-16", "UTF-8", "ISO-8859-1"])
def test_entity_declarations_are_found_in_any_encoding(encoding):
    data = BOMB.replace('encoding="UTF-16"', f'encoding="{encoding}"').encode(encoding)
    with pytest.raises(xml_safe.EntityDeclared):
        xml_safe.fromstring(data)
    with pytest.raises(FeedError, match="ENTITY"):
        parse_feed(data)
    with pytest.raises(ProviderError, match="ENTITY"):
        safe_xml(data)


def test_utf16_feed_without_entities_still_parses():
    items = parse_feed(FEED.encode("utf-16"))
    assert [i.title for i in items] == ["Judul satu"]


def test_onvif_dtd_behind_a_long_comment_is_refused():
    text = ('<?xml version="1.0"?><!--' + "x" * 3000 + '--><!DOCTYPE e [<!ENTITY a "aaaa">]>'
            '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">&a;</s:Envelope>')
    with pytest.raises(OnvifError):
        parse_xml(text)


def test_malformed_xml_is_reported_by_the_parser():
    import xml.etree.ElementTree as ET
    with pytest.raises(ET.ParseError):
        xml_safe.fromstring(b"<rss><channel>")
