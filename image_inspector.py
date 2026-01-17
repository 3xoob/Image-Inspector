#!/usr/bin/env python3
import argparse
import base64
import binascii
import re
import string
from pathlib import Path
from typing import Dict, Optional, List, Tuple

from PIL import Image, ExifTags


PGP_BEGIN_MARKERS = [
    b"-----BEGIN PGP PUBLIC KEY BLOCK-----",
    b"-----BEGIN PGP PRIVATE KEY BLOCK-----",
]
PGP_END_MARKERS = [
    b"-----END PGP PUBLIC KEY BLOCK-----",
    b"-----END PGP PRIVATE KEY BLOCK-----",
]

EMBEDDED_SIGNATURES = {
    b"PK\x03\x04": "ZIP archive",
    b"\x89PNG\r\n\x1a\n": "PNG image",
    b"\xff\xd8\xff": "JPEG image",
    b"%PDF-": "PDF document",
    b"7z\xbc\xaf\x27\x1c": "7z archive",
}

BASE64_RE = re.compile(rb"(?:[A-Za-z0-9+/]{4}){8,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def _rational_to_float(value) -> float:
    try:
        if hasattr(value, "numerator") and hasattr(value, "denominator"):
            denom = value.denominator or 1
            return float(value.numerator) / float(denom)
        if isinstance(value, (list, tuple)) and len(value) == 2:
            denom = value[1] or 1
            return float(value[0]) / float(denom)
        return float(value)
    except Exception:
        return 0.0


def _normalize_exif_text(value: Optional[object]) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, bytes):
        for encoding in ("utf-8", "latin-1"):
            try:
                return value.decode(encoding, errors="replace").strip("\x00 ").strip()
            except Exception:
                continue
        return value.decode("latin-1", errors="replace").strip("\x00 ").strip()
    return str(value).strip()


def _convert_gps_coord(coord, ref) -> Optional[float]:
    if not coord:
        return None
    ref_text = _normalize_exif_text(ref)
    parts = list(coord) if isinstance(coord, (list, tuple)) else [coord]
    if len(parts) < 2:
        return None
    degrees = _rational_to_float(parts[0])
    minutes = _rational_to_float(parts[1])
    seconds = _rational_to_float(parts[2]) if len(parts) > 2 else 0.0
    result = degrees + (minutes / 60.0) + (seconds / 3600.0)
    if ref_text in ["S", "W"]:
        result *= -1
    return result


def _format_gps_datetime(date_stamp: Optional[object], time_stamp: Optional[object]) -> Optional[str]:
    date_text = _normalize_exif_text(date_stamp)
    if date_text:
        date_text = date_text.replace("-", ":")

    time_text = None
    if isinstance(time_stamp, (list, tuple)) and time_stamp:
        parts = [_rational_to_float(part) for part in time_stamp[:3]]
        while len(parts) < 3:
            parts.append(0.0)
        time_text = f"{int(parts[0]):02d}:{int(parts[1]):02d}:{int(round(parts[2])):02d}"

    if date_text and time_text:
        return f"{date_text} {time_text}"
    if date_text:
        return date_text
    return None


def extract_metadata(image_path: Path) -> Dict[str, Optional[str]]:
    data = {
        "lat": None,
        "lon": None,
        "device": None,
        "date": None,
    }

    with Image.open(image_path) as img:
        exif = img.getexif()
        if not exif:
            return data

        tagged = {}
        for key, value in exif.items():
            tag_name = ExifTags.TAGS.get(key, key)
            tagged[tag_name] = value

        make = _normalize_exif_text(tagged.get("Make"))
        model = _normalize_exif_text(tagged.get("Model"))
        if make or model:
            if make and model:
                data["device"] = f"{make} {model}".strip()
            else:
                data["device"] = (make or model).strip()

        data["date"] = _normalize_exif_text(
            tagged.get("DateTimeOriginal")
            or tagged.get("DateTimeDigitized")
            or tagged.get("DateTime")
        )

        gps_info = tagged.get("GPSInfo")
        if not isinstance(gps_info, dict):
            try:
                gps_info = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except Exception:
                gps_info = None

        if isinstance(gps_info, dict):
            gps_tagged = {}
            for key, value in gps_info.items():
                gps_tag_name = ExifTags.GPSTAGS.get(key, key)
                gps_tagged[gps_tag_name] = value

            lat = _convert_gps_coord(
                gps_tagged.get("GPSLatitude"), gps_tagged.get("GPSLatitudeRef")
            )
            lon = _convert_gps_coord(
                gps_tagged.get("GPSLongitude"), gps_tagged.get("GPSLongitudeRef")
            )
            if lat is not None:
                data["lat"] = f"{lat:.6f}"
            if lon is not None:
                data["lon"] = f"{lon:.6f}"
            if data["date"] is None:
                gps_date = _format_gps_datetime(
                    gps_tagged.get("GPSDateStamp"), gps_tagged.get("GPSTimeStamp")
                )
                if gps_date:
                    data["date"] = gps_date

    return data


def _bits_to_bytes(bits: List[int]) -> bytes:
    output = bytearray()
    for i in range(0, len(bits) - 7, 8):
        byte = 0
        for j in range(8):
            byte = (byte << 1) | bits[i + j]
        output.append(byte)
    return bytes(output)


def _extract_lsb_payload(image_path: Path) -> bytes:
    with Image.open(image_path) as img:
        img = img.convert("RGB")
        if hasattr(img, "get_flattened_data"):
            pixels = list(img.get_flattened_data())
        else:
            pixels = list(img.getdata())

    bits = []
    for r, g, b in pixels:
        bits.append(r & 1)
        bits.append(g & 1)
        bits.append(b & 1)

    return _bits_to_bytes(bits)


def _extract_trailing_bytes(file_bytes: bytes) -> bytes:
    if file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        marker = b"IEND"
        idx = file_bytes.rfind(marker)
        if idx != -1:
            return file_bytes[idx + len(marker) :]
    if file_bytes.startswith(b"\xff\xd8"):
        idx = file_bytes.rfind(b"\xff\xd9")
        if idx != -1:
            return file_bytes[idx + 2 :]
    return b""


def _find_pgp_blocks(payload: bytes) -> List[str]:
    blocks = []
    for begin_marker in PGP_BEGIN_MARKERS:
        start = 0
        while True:
            start = payload.find(begin_marker, start)
            if start == -1:
                break
            end = None
            for end_marker in PGP_END_MARKERS:
                candidate = payload.find(end_marker, start)
                if candidate != -1:
                    end = candidate + len(end_marker)
                    break
            if end:
                block = payload[start:end]
            else:
                block = payload[start:]
            blocks.append(block.decode("latin-1", errors="replace"))
            start += len(begin_marker)
    return blocks


def _extract_printable_strings(payload: bytes, min_len: int = 16, limit: int = 50) -> List[str]:
    results = []
    current = []
    for byte in payload:
        char = chr(byte)
        if char in string.printable and char not in "\x0b\x0c":
            current.append(char)
        else:
            if len(current) >= min_len:
                results.append("".join(current))
            current = []
        if len(results) >= limit:
            break
    if len(current) >= min_len and len(results) < limit:
        results.append("".join(current))
    return results


def _decode_base64_blocks(payload: bytes, limit: int = 10) -> List[bytes]:
    decoded = []
    for match in BASE64_RE.finditer(payload):
        chunk = match.group(0)
        if len(decoded) >= limit:
            break
        try:
            decoded_bytes = base64.b64decode(chunk, validate=True)
        except binascii.Error:
            continue
        decoded.append(decoded_bytes)
    return decoded


def _detect_embedded_signatures(payload: bytes) -> List[str]:
    findings = []
    for signature, label in EMBEDDED_SIGNATURES.items():
        idx = payload.find(signature)
        if idx != -1:
            findings.append(f"{label} signature at offset {idx}")
    return findings


def detect_steganography(image_path: Path) -> Dict[str, List[str]]:
    lsb_payload = _extract_lsb_payload(image_path)
    file_bytes = image_path.read_bytes()
    trailing = _extract_trailing_bytes(file_bytes)

    pgp_blocks = []
    pgp_blocks.extend(_find_pgp_blocks(lsb_payload))
    pgp_blocks.extend(_find_pgp_blocks(file_bytes))
    if trailing:
        pgp_blocks.extend(_find_pgp_blocks(trailing))

    decoded_blocks = []
    for decoded in _decode_base64_blocks(lsb_payload):
        decoded_blocks.extend(_find_pgp_blocks(decoded))
    for decoded in _decode_base64_blocks(file_bytes):
        decoded_blocks.extend(_find_pgp_blocks(decoded))

    # Deduplicate while preserving order.
    combined_pgp = []
    seen = set()
    for block in pgp_blocks + decoded_blocks:
        fingerprint = binascii.crc32(block.encode("latin-1", errors="replace"))
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        combined_pgp.append(block)

    lsb_strings = _extract_printable_strings(lsb_payload)
    trailing_strings = _extract_printable_strings(trailing) if trailing else []
    raw_strings = _extract_printable_strings(file_bytes)

    embedded = _detect_embedded_signatures(trailing) if trailing else []

    return {
        "pgp_blocks": combined_pgp,
        "lsb_strings": lsb_strings,
        "raw_strings": raw_strings,
        "trailing_strings": trailing_strings,
        "embedded_signatures": embedded,
    }


def build_report(
    metadata: Optional[Dict[str, Optional[str]]],
    stego: Optional[Dict[str, List[str]]],
    verbose: bool = False,
) -> str:
    lines = []
    if metadata is not None:
        lines.append("Metadata")
        lines.append("--------")
        lat = metadata.get("lat")
        lon = metadata.get("lon")
        if lat and lon:
            lines.append(f"Lat/Lon: ({lat}) / ({lon})")
        else:
            lines.append("Lat/Lon: Not found")
        device = metadata.get("device") or "Not found"
        lines.append(f"Device: {device}")
        date = metadata.get("date") or "Not found"
        lines.append(f"Date: {date}")
        lines.append("")

    if stego is not None:
        lines.append("Steganography")
        lines.append("-------------")
        pgp_blocks = stego.get("pgp_blocks", [])
        if pgp_blocks:
            lines.append("PGP Blocks:")
            lines.extend(pgp_blocks)
        else:
            lines.append("PGP Blocks: None found")
        lines.append("")
        embedded = stego.get("embedded_signatures", [])
        if embedded:
            lines.append("Embedded Signatures:")
            lines.extend(embedded)
        else:
            lines.append("Embedded Signatures: None found")
        lines.append("")
        lsb_strings = stego.get("lsb_strings", [])
        if lsb_strings:
            lines.append("LSB Strings:")
            lines.extend(lsb_strings)
        else:
            lines.append("LSB Strings: None found")
        lines.append("")
        if verbose:
            trailing_strings = stego.get("trailing_strings", [])
            if trailing_strings:
                lines.append("Trailing Strings:")
                lines.extend(trailing_strings)
            else:
                lines.append("Trailing Strings: None found")
            lines.append("")
            raw_strings = stego.get("raw_strings", [])
            if raw_strings:
                lines.append("Raw Strings:")
                lines.extend(raw_strings)
            else:
                lines.append("Raw Strings: None found")
            lines.append("")

    return "\n".join(lines).strip() + "\n"


def _colorize(text: str) -> str:
    color_map = {
        "Metadata": "\x1b[1;34mMetadata\x1b[0m",
        "--------": "\x1b[34m--------\x1b[0m",
        "Steganography": "\x1b[1;35mSteganography\x1b[0m",
        "-------------": "\x1b[35m-------------\x1b[0m",
        "PGP Blocks:": "\x1b[1;36mPGP Blocks:\x1b[0m",
        "Embedded Signatures:": "\x1b[1;36mEmbedded Signatures:\x1b[0m",
        "LSB Strings:": "\x1b[1;36mLSB Strings:\x1b[0m",
        "Trailing Strings:": "\x1b[1;36mTrailing Strings:\x1b[0m",
        "Raw Strings:": "\x1b[1;36mRaw Strings:\x1b[0m",
    }
    for label, colored in color_map.items():
        text = text.replace(label, colored)
    text = text.replace("Not found", "\x1b[2mNot found\x1b[0m")
    text = text.replace("None found", "\x1b[2mNone found\x1b[0m")
    return text


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Image Inspector - extract metadata and detect hidden data in images"
    )
    parser.add_argument("image", help="Path to the image file to analyze")
    parser.add_argument("-m", "--metadata", action="store_true", help="Extract metadata")
    parser.add_argument(
        "-s",
        "--steganography",
        action="store_true",
        help="Detect and extract hidden data",
    )
    parser.add_argument(
        "-o", "--output", help="File name to save output (defaults to stdout)"
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Include raw and trailing string dumps",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if not args.metadata and not args.steganography:
        raise SystemExit("Select -m and/or -s to choose analysis type.")

    image_path = Path(args.image)
    if not image_path.exists():
        raise SystemExit(f"Image not found: {image_path}")

    metadata = extract_metadata(image_path) if args.metadata else None
    stego = detect_steganography(image_path) if args.steganography else None

    report = build_report(metadata, stego, verbose=args.verbose)

    if args.output:
        output_path = Path(args.output)
        output_path.write_text(report, encoding="utf-8")
        print(f"Data saved in {output_path}")
    else:
        print(_colorize(report))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
