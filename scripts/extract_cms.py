#!/usr/bin/env python3
"""Extrai a última assinatura de um PDF para conferência com o openssl.

Uso: extract_cms.py <pdf> <sig.der> <content.bin>

- sig.der: o CMS (SignedData) em DER, tirado do hex de /Contents e cortado
  pelo tamanho declarado no próprio DER (o resto é preenchimento de zeros).
- content.bin: os bytes cobertos pelo /ByteRange (o que foi resumido).

Depois:
  openssl cms -verify -binary -inform DER -in sig.der -content content.bin \
      -noverify -out /dev/null
"""

import re
import sys

BYTE_RANGE = re.compile(rb"/ByteRange\s*\[\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*\]")


def der_length(der: bytes) -> int:
    """Tamanho total (cabeçalho + valor) do primeiro objeto DER."""
    if len(der) < 2 or der[0] != 0x30:
        raise ValueError("/Contents não começa com uma SEQUENCE DER")
    first = der[1]
    if first < 0x80:
        return 2 + first
    count = first & 0x7F
    if count == 0 or count > 4 or len(der) < 2 + count:
        raise ValueError("tamanho DER inválido em /Contents")
    return 2 + count + int.from_bytes(der[2 : 2 + count], "big")


def extract(pdf: bytes) -> tuple[bytes, bytes]:
    matches = list(BYTE_RANGE.finditer(pdf))
    if not matches:
        raise ValueError("o PDF não tem /ByteRange")
    # A última assinatura é a do /ByteRange que chega mais longe no arquivo.
    a, b, c, d = max(
        (tuple(int(g) for g in m.groups()) for m in matches), key=lambda r: r[2] + r[3]
    )
    if a != 0 or b > c or c + d > len(pdf):
        raise ValueError(f"/ByteRange incoerente: {[a, b, c, d]}")

    hole = pdf[b:c].strip()
    if not (hole.startswith(b"<") and hole.endswith(b">")):
        raise ValueError("o intervalo fora do /ByteRange não é a string hex de /Contents")
    der = bytes.fromhex(hole[1:-1].decode("ascii"))
    der = der[: der_length(der)]

    content = pdf[a : a + b] + pdf[c : c + d]
    return der, content


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    pdf_path, sig_path, content_path = sys.argv[1:]
    with open(pdf_path, "rb") as f:
        pdf = f.read()
    try:
        der, content = extract(pdf)
    except ValueError as err:
        print(f"{pdf_path}: {err}", file=sys.stderr)
        return 1
    with open(sig_path, "wb") as f:
        f.write(der)
    with open(content_path, "wb") as f:
        f.write(content)
    print(f"{pdf_path}: CMS de {len(der)} bytes, {len(content)} bytes cobertos")
    return 0


if __name__ == "__main__":
    sys.exit(main())
