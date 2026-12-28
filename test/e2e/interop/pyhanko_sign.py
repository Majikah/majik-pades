#!/usr/bin/env python3
"""Create a third-party Ed25519 PAdES-B-B signature using pyHanko."""

from __future__ import annotations

import sys
from pathlib import Path

from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigSeedSubFilter


def main() -> int:
    if len(sys.argv) != 6:
        print(
            "usage: pyhanko_sign.py INPUT_PDF OUTPUT_PDF SIGNER_KEY SIGNER_CERT ROOT_CERT",
            file=sys.stderr,
        )
        return 64

    input_path = Path(sys.argv[1])
    output_path = Path(sys.argv[2])
    key_path = Path(sys.argv[3])
    certificate_path = Path(sys.argv[4])
    root_certificate_path = Path(sys.argv[5])
    for path in (input_path, key_path, certificate_path, root_certificate_path):
        if not path.is_file():
            print(f"required test input does not exist: {path}", file=sys.stderr)
            return 66

    signer = signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(certificate_path),
        ca_chain_files=(str(root_certificate_path),),
    )
    if signer is None:
        print("pyHanko could not load the independent test signer.", file=sys.stderr)
        return 1

    metadata = signers.PdfSignatureMetadata(
        field_name="pyHanko-Independent-E2E",
        md_algorithm="sha512",
        subfilter=SigSeedSubFilter.PADES,
    )
    pdf_signer = signers.PdfSigner(metadata, signer=signer)
    with input_path.open("rb") as source, output_path.open("wb") as target:
        writer = IncrementalPdfFileWriter(source)
        pdf_signer.sign_pdf(writer, output=target)

    if not output_path.is_file() or output_path.stat().st_size == 0:
        print("pyHanko did not produce a non-empty signed PDF.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
