#!/usr/bin/env bash
# Confere as amostras PAdES com ferramentas externas.
#
# Uso: scripts/check_pades.sh <dir>
#
# <dir> deve ter etsi.pdf e icp-brasil.pdf, gravados por
#   PADES_SAMPLES_DIR=<dir> cargo test -p themis-icp --test pades_samples
#
# - etsi.pdf: qpdf --check e pdfsig (exige "Signature is Valid" e
#   "Total document signed").
# - icp-brasil.pdf: qpdf --check, extract_cms.py e openssl cms -verify (exige
#   "Verification successful"). O pdfsig não conhece /SubFilter /PBAD.PAdES
#   (mostra "Signature Type: unknown"), por isso a checagem é pelo openssl.
#
# -noverify: o certificado de teste é autoassinado; o que se confere aqui é a
# integridade (resumo + assinatura RSA), não a cadeia ICP-Brasil.
set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "uso: $0 <dir>" >&2
    exit 2
fi
dir=$1
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

for tool in qpdf pdfsig openssl python3; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "erro: '$tool' não encontrado no PATH" >&2
        exit 1
    fi
done

for file in etsi.pdf icp-brasil.pdf; do
    if [[ ! -f "$dir/$file" ]]; then
        echo "erro: $dir/$file não existe" >&2
        exit 1
    fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

fail() {
    echo "FALHOU: $*" >&2
    exit 1
}

# qpdf --check sai com 0 (ok), 2 (erros) ou 3 (só avisos); avisos são aceitos.
qpdf_check() {
    local status=0
    qpdf --check "$1" >"$work/qpdf.out" 2>&1 || status=$?
    if [[ $status -ne 0 && $status -ne 3 ]]; then
        cat "$work/qpdf.out" >&2
        fail "$1: qpdf --check (status $status)"
    fi
    echo "$(basename "$1"): qpdf --check ok"
}

# --- etsi.pdf: pdfsig ---
etsi="$dir/etsi.pdf"
qpdf_check "$etsi"
pdfsig "$etsi" >"$work/pdfsig.out" 2>&1 || true
grep -q "Signature Validation: Signature is Valid" "$work/pdfsig.out" \
    || { cat "$work/pdfsig.out" >&2; fail "etsi.pdf: pdfsig não diz 'Signature is Valid'"; }
grep -q "Total document signed" "$work/pdfsig.out" \
    || { cat "$work/pdfsig.out" >&2; fail "etsi.pdf: pdfsig não diz 'Total document signed'"; }
echo "etsi.pdf: Signature is Valid / Total document signed"

# --- icp-brasil.pdf: openssl cms ---
icp="$dir/icp-brasil.pdf"
qpdf_check "$icp"
python3 "$here/extract_cms.py" "$icp" "$work/sig.der" "$work/content.bin"
openssl cms -verify -binary -inform DER -in "$work/sig.der" -content "$work/content.bin" \
    -noverify -out /dev/null >"$work/openssl.out" 2>&1 || true
grep -q "Verification successful" "$work/openssl.out" \
    || { cat "$work/openssl.out" >&2; fail "icp-brasil.pdf: openssl cms -verify"; }
echo "icp-brasil.pdf: CMS Verification successful"
