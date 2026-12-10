import pytest

from crypto_forensics.sanctions import SanctionsScreener


@pytest.fixture
def screener():
    return SanctionsScreener(
        [
            {
                "entity_id": "1",
                "entity_name": "EXAMPLE SANCTIONED ENTITY",
                "currency": "XBT",
                "address": "1BadActorAddressXXXXXXXXXXXXXXXXXX",
                "programs": ["CYBER2"],
                "lists": ["SDN List"],
            }
        ]
    )


def test_exact_match_is_found(screener):
    hit = screener.check("1BadActorAddressXXXXXXXXXXXXXXXXXX")
    assert hit is not None
    assert hit.entity_name == "EXAMPLE SANCTIONED ENTITY"
    assert "CYBER2" in hit.programs


def test_match_is_case_insensitive(screener):
    hit = screener.check("1badactoraddressxxxxxxxxxxxxxxxxxx")
    assert hit is not None


def test_unknown_address_has_no_hit(screener):
    assert screener.check("1SomeOtherCleanAddress") is None


def test_check_many_returns_only_hits(screener):
    hits = screener.check_many(["1BadActorAddressXXXXXXXXXXXXXXXXXX", "1Clean"])
    assert list(hits.keys()) == ["1BadActorAddressXXXXXXXXXXXXXXXXXX"]


def test_len_reports_dataset_size(screener):
    assert len(screener) == 1


def test_from_file_missing_path_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        SanctionsScreener.from_file(tmp_path / "does_not_exist.json")
