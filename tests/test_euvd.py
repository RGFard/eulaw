import pytest

from eulaw import euvd

ITEM = {
    "id": "EUVD-2021-34768",
    "aliases": "CVE-2021-44228\nGHSA-jfh8-c2jp-5v3q\n",
    "exploitedSince": "Dec 10, 2021, 12:00:00 AM",
    "baseScore": 10.0,
    "description": "Apache Log4j2 JNDI ...",
}


def test_parse_record_splits_aliases():
    r = euvd.parse_record(ITEM)
    assert r.euvd_id == "EUVD-2021-34768"
    assert r.aliases == ("CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q")
    assert r.cve_ids == ("CVE-2021-44228",)


def test_fetch_exploited_reads_all_pages():
    pages = {
        0: {"items": [dict(ITEM, id=f"EUVD-A-{i}") for i in range(100)], "total": 150},
        1: {"items": [dict(ITEM, id=f"EUVD-B-{i}") for i in range(50)], "total": 150},
    }
    seen = []

    def fake_fetch(url):
        page = int(url.rsplit("page=", 1)[1])
        seen.append(page)
        return pages[page]

    records = euvd.fetch_exploited(fake_fetch)
    assert len(records) == 150 and seen == [0, 1]


def test_index_and_cache_roundtrip(tmp_path):
    r = euvd.parse_record(ITEM)
    idx = euvd.build_index([r])
    assert idx["GHSA-JFH8-C2JP-5V3Q"] is r
    path = tmp_path / "c.json"
    euvd.save_cache([r], path)
    assert euvd.load_cache(path) == [r]


@pytest.mark.live
def test_live_enisa_has_log4shell():
    records = euvd.fetch_exploited()
    assert len(records) > 1000
    assert "CVE-2021-44228" in euvd.build_index(records)
