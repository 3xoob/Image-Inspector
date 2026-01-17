#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="python3"

if [[ -x "${ROOT_DIR}/.venv/bin/python" ]]; then
  PYTHON="${ROOT_DIR}/.venv/bin/python"
fi

run() {
  echo "+ $*"
  "$@"
}

run "${PYTHON}" -m pytest

run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -m -o /tmp/metadata1.txt "${ROOT_DIR}/resources/image-example1.jpeg"
run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -m -o /tmp/metadata2.txt "${ROOT_DIR}/resources/image-example2.jpeg"
run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -m -o /tmp/metadata3.txt "${ROOT_DIR}/resources/image-example3.jpeg"
run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -m -o /tmp/metadata4.txt "${ROOT_DIR}/resources/image-example4.jpeg"

run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -s -o /tmp/hidden_data1.txt "${ROOT_DIR}/resources/image-example1.jpeg"
run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -s -o /tmp/hidden_data2.txt "${ROOT_DIR}/resources/image-example2.jpeg"
run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -s -o /tmp/hidden_data3.txt "${ROOT_DIR}/resources/image-example3.jpeg"
run "${PYTHON}" "${ROOT_DIR}/image_inspector.py" -s -o /tmp/hidden_data4.txt "${ROOT_DIR}/resources/image-example4.jpeg"

RG_BIN="rg"
if ! command -v rg >/dev/null 2>&1; then
  RG_BIN="grep"
fi

run "${RG_BIN}" -q "BEGIN PGP PUBLIC KEY BLOCK" /tmp/hidden_data1.txt
run "${RG_BIN}" -q "END PGP PUBLIC KEY BLOCK" /tmp/hidden_data1.txt
run "${RG_BIN}" -q "BEGIN PGP PUBLIC KEY BLOCK" /tmp/hidden_data2.txt
run "${RG_BIN}" -q "END PGP PUBLIC KEY BLOCK" /tmp/hidden_data2.txt
run "${RG_BIN}" -q "BEGIN PGP PUBLIC KEY BLOCK" /tmp/hidden_data3.txt
run "${RG_BIN}" -q "END PGP PUBLIC KEY BLOCK" /tmp/hidden_data3.txt
run "${RG_BIN}" -q "BEGIN PGP PUBLIC KEY BLOCK" /tmp/hidden_data4.txt
run "${RG_BIN}" -q "END PGP PUBLIC KEY BLOCK" /tmp/hidden_data4.txt

echo "All tests completed successfully."
