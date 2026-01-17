# Image Inspector

Image Inspector is a CLI tool for analyzing images to extract metadata and detect hidden data (such as PGP keys) using basic steganography techniques.

## Features

- Metadata extraction (GPS latitude/longitude, device make/model, capture date)
- Steganography detection
  - LSB (least significant bit) extraction
  - PGP block detection from raw bytes and trailing data
  - Base64 decoding of hidden blocks
  - Printable string extraction and embedded signature detection
- Report output to stdout or a specified file
- Optional GUI using Tkinter

## Prerequisites

- Python 3.9+
- Dependencies:
  - Pillow

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Optional CLI install (enables `image-inspector` entry point):

```bash
python3 -m pip install -e .
```

## Usage

```bash
python3 image_inspector.py --help
```

Or, if installed:

```bash
image-inspector --help
```

Examples:

```bash
python3 image_inspector.py -m -o metadata.txt image-example1.jpeg
```

```bash
python3 image_inspector.py -s -o hidden_data.txt image-example1.jpeg
```

```bash
python3 image_inspector.py -m -s -o report.txt image-example1.jpeg
```

Verbose output (includes raw and trailing strings):

```bash
python3 image_inspector.py -m -s -v image-example1.jpeg
```

GUI (Tkinter):

```bash
python3 gui.py
```

## Output Format

Reports are plain text and include sections for metadata and steganography results. If an item is not found, the report will say so explicitly.
Raw and trailing string dumps are hidden by default; use `-v/--verbose` to include them.

## Expected Outputs (Samples)

The PGP blocks are long, so this shows the beginning and end only.

Metadata examples:

- `image-example1.jpeg`: Lat/Lon present, Device/Date not found
- `image-example3.jpeg`: Device `NIKON CORPORATION NIKON D3200`, Date `2015:12:15 17:47:28`

Steganography examples:

- `image-example1.jpeg` begins with `-----BEGIN PGP PUBLIC KEY BLOCK-----` and ends with `-----END PGP PUBLIC KEY BLOCK-----`
- `image-example2.jpeg` begins with `-----BEGIN PGP PUBLIC KEY BLOCK-----` and ends with `-----END PGP PUBLIC KEY BLOCK-----`
- `image-example3.jpeg` begins with `-----BEGIN PGP PUBLIC KEY BLOCK-----` and ends with `-----END PGP PUBLIC KEY BLOCK-----`
- `image-example4.jpeg` begins with `-----BEGIN PGP PUBLIC KEY BLOCK-----` and ends with `-----END PGP PUBLIC KEY BLOCK-----`

## Ethical and Legal Use

- Always obtain explicit permission before analyzing any image.
- Respect privacy; metadata and hidden data can be sensitive.
- Follow local laws and organizational policies about digital evidence handling.
- This tool is for educational purposes only. Misuse may be illegal.

## Role Play Q&A (Audit Prep)

**What is metadata in the context of digital images, and why is it important?**  
Metadata is information stored alongside image pixels, such as timestamps, device make/model, and GPS coordinates. It is important because it can establish when, where, and how an image was captured, which is crucial for digital forensics and investigation timelines.

**How does steganography work, and what are its potential uses and risks?**  
Steganography hides data inside other data (like images) so the content is not obvious. It can be used for legitimate watermarking or confidential communications, but it can also hide malicious or illicit information. Detection helps investigators uncover concealed content.

**What challenges did you face while developing the Image Inspector tool, and how did you address them?**  
Handling inconsistent EXIF structures across images was a key challenge. The tool now checks multiple EXIF representations for GPS data and fails gracefully when fields are missing.

**How can this tool be used in real-life digital forensics or cybersecurity scenarios?**  
It can quickly surface location/time data for investigative triage and detect hidden payloads that could indicate data exfiltration or covert communication. It also helps analysts document findings in a repeatable report format.

**What ethical considerations should be taken into account when analyzing images for hidden data?**  
Always obtain permission, minimize exposure of sensitive data, and follow legal procedures. Metadata can reveal personal information, so investigators must treat findings with confidentiality and respect privacy laws.

## Troubleshooting

- If you see `Image not found`, check the image path and file name.
- If metadata or hidden data is not detected, the image may not contain it.

## Testing

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest
```

## Disclaimer

This project is provided for educational purposes only. The author and institution assume no responsibility for misuse or unauthorized analysis of images.
