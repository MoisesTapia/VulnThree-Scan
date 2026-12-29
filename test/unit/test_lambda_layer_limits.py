import zipfile

import pytest

from web.scans import lambda_layer


def test_compressed_requirements_cannot_exceed_uncompressed_limit(tmp_path):
    path = tmp_path / "layer.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("requirements.txt", "a" * (lambda_layer.MAX_REQUIREMENTS_LENGTH + 1))
    assert path.stat().st_size < 1000
    with pytest.raises(ValueError, match="requirements file exceeds"):
        lambda_layer.extract_requirements_from_layer(str(path))


def test_archive_rejects_excess_entries_and_total_size(tmp_path, monkeypatch):
    path = tmp_path / "layer.zip"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("one", "123")
        archive.writestr("two", "456")
    monkeypatch.setattr(lambda_layer, "MAX_LAYER_ENTRIES", 1)
    with pytest.raises(ValueError, match="entries"):
        lambda_layer.extract_requirements_from_layer(str(path))
    monkeypatch.setattr(lambda_layer, "MAX_LAYER_ENTRIES", 2)
    monkeypatch.setattr(lambda_layer, "MAX_LAYER_UNCOMPRESSED_SIZE", 5)
    with pytest.raises(ValueError, match="uncompressed size"):
        lambda_layer.extract_requirements_from_layer(str(path))


@pytest.mark.parametrize("data", [b"", b"not a zip"])
def test_invalid_archive_is_a_controlled_error(tmp_path, data):
    path = tmp_path / "layer.zip"
    path.write_bytes(data)
    with pytest.raises(ValueError, match="Invalid or corrupt"):
        lambda_layer.extract_requirements_from_layer(str(path))
