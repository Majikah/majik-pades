#!/usr/bin/env python3
"""Independent pyHanko PAdES verifier used by the opt-in MajikPAdES E2E suite."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from pyhanko.keys import load_cert_from_pemder
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext


def main() -> int:
    if len(sys.argv) != 3:
        print(
            "usage: pyhanko_validate.py SIGNED_PDF TRUST_ROOT_CERTIFICATE",
            file=sys.stderr,
        )
        return 64

    pdf_path = Path(sys.argv[1])
    root_path = Path(sys.argv[2])
    if not pdf_path.is_file() or not root_path.is_file():
        print("The signed PDF and explicit root certificate must exist.", file=sys.stderr)
        return 66

    root = load_cert_from_pemder(str(root_path))
    validation_context = ValidationContext(
        trust_roots=[root],
        allow_fetching=False,
    )

    with pdf_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=True)
        signatures = reader.embedded_signatures
        if not signatures:
            print(json.dumps({"signatures": []}))
            return 2

        results: list[dict[str, Any]] = []
        for embedded in signatures:
            status = validate_pdf_signature(
                embedded,
                validation_context,
                skip_diff=False,
            )
            results.append(
                {
                    "fieldName": embedded.field_name,
                    "intact": bool(status.intact),
                    "valid": bool(status.valid),
                    "trusted": bool(status.trusted),
                    "bottomLine": bool(status.bottom_line),
                    "revoked": bool(status.revoked),
                    "coverage": getattr(status.coverage, "name", None),
                    "modificationLevel": getattr(
                        status.modification_level,
                        "name",
                        None,
                    ),
                }
            )

    print(json.dumps({"signatures": results}, sort_keys=True))
    if not results or not all(
        item["intact"] and item["valid"] and item["trusted"]
        for item in results
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
