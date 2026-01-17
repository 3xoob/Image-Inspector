from pathlib import Path

from image_inspector import detect_steganography, extract_metadata


BASE_DIR = Path(__file__).resolve().parents[1]
RESOURCES = BASE_DIR / "resources"


def test_metadata_example1_has_gps():
    data = extract_metadata(RESOURCES / "image-example1.jpeg")
    assert data["lat"] is not None
    assert data["lon"] is not None


def test_metadata_example3_has_device_and_date():
    data = extract_metadata(RESOURCES / "image-example3.jpeg")
    assert data["device"] is not None
    assert data["date"] is not None


def test_steganography_examples_have_pgp_blocks():
    for name in [
        "image-example1.jpeg",
        "image-example2.jpeg",
        "image-example3.jpeg",
        "image-example4.jpeg",
    ]:
        stego = detect_steganography(RESOURCES / name)
        blocks = stego.get("pgp_blocks", [])
        assert any("BEGIN PGP" in block for block in blocks)
