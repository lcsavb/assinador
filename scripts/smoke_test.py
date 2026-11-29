#!/usr/bin/env python3
"""Live smoke test: drive the Themis HTTP microservice from Python.

Generates a minimal valid PDF, then runs the full flow of a provider against a
running themis-icp-server:  start -> poll (until approved on phone) -> exchange -> sign.

  vidaas (default): push notification in the VIDaaS app.
  birdid:           QR code scanned in the Bird ID app; the server receives
                    Bird's callback and swaps the JWT before the poll says approved.

Usage:
    python3 scripts/smoke_test.py <CPF> [--provider vidaas|birdid]
        [--base http://localhost:8080] [--out signed.pdf] [--timeout N] [--token TOKEN]
"""

import argparse
import base64
import shutil
import subprocess
import sys
import time

import requests


def check(r: requests.Response) -> requests.Response:
    """Raise for status, but surface the server's JSON error detail first."""
    if not r.ok:
        print(f"      <- HTTP {r.status_code}: {r.text}", file=sys.stderr)
    r.raise_for_status()
    return r


def check_birdid(r: requests.Response) -> requests.Response:
    """Like `check`, but prints the server's `error`/`detail` and a hint for 402."""
    if not r.ok:
        try:
            body = r.json()
        except ValueError:
            body = None
        if isinstance(body, dict):
            error, detail = body.get("error"), body.get("detail")
        else:
            error, detail = None, r.text
        print(f"      <- HTTP {r.status_code}: error={error} detail={detail}", file=sys.stderr)
        if r.status_code == 402 and error == "insufficient_credits":
            print("      O titular precisa ter créditos de assinatura no Bird ID",
                  file=sys.stderr)
    r.raise_for_status()
    return r


def print_qr(link: str) -> None:
    """Show `link` as a QR code in the terminal, if some tool for that is around."""
    sys.stdout.flush()  # keep the QR after the lines already printed
    try:
        import qrcode  # type: ignore[import-not-found]
    except ImportError:
        qrcode = None
    if qrcode is not None:
        qr = qrcode.QRCode(border=1)
        qr.add_data(link)
        qr.print_ascii(invert=True)
        return
    if shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "UTF8", "-m", "1", link], check=False)
        return
    print("      (instale `pip install qrcode` ou `qrencode` para ver o QR aqui;"
          " gere o QR a partir do link acima)")


def build_minimal_pdf(text: str) -> bytes:
    """Assemble a tiny, valid single-page PDF with a correct xref table."""
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 320 120] "
        b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\nBT /F1 16 Tf 24 60 Td (%s) Tj ET\nendstream"
        % (len(text) + 22, text.encode("latin-1")),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objects, start=1):
        offsets.append(len(pdf))
        pdf += b"%d 0 obj\n" % i + body + b"\nendobj\n"

    xref_pos = len(pdf)
    pdf += b"xref\n0 %d\n" % (len(objects) + 1)
    pdf += b"0000000000 65535 f \n"
    for off in offsets:
        pdf += b"%010d 00000 n \n" % off
    pdf += (
        b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF"
        % (len(objects) + 1, xref_pos)
    )
    return bytes(pdf)


def run_vidaas(args: argparse.Namespace, base: str, pdf: bytes, headers: dict) -> int:
    # 1. start push authorization (triggers the prompt on the phone)
    print("\n[1/4] /v1/auth/start -> disparando push no celular...")
    r = check(requests.post(f"{base}/v1/auth/start", json={"cpf": args.cpf},
                            headers=headers, timeout=30))
    start = r.json()
    code, verifier = start["code"], start["verifier"]
    print(f"      code={code[:12]}...  (aprove a notificacao no app VIDaaS)")

    # 2. poll until approved
    print("[2/4] /v1/auth/poll -> aguardando aprovacao...")
    deadline = time.time() + args.timeout
    while True:
        r = check(requests.get(f"{base}/v1/auth/poll", params={"code": code},
                                headers=headers, timeout=30))
        body = r.json()
        if body["status"] == "approved":
            authorization_token = body["authorization_token"]
            print("      aprovado!")
            break
        if time.time() > deadline:
            print("      TIMEOUT aguardando aprovacao.", file=sys.stderr)
            return 2
        print("      pending... (nova tentativa em 3s)")
        time.sleep(3)

    # 3. exchange code+verifier for the access token
    print("[3/4] /v1/auth/exchange -> obtendo access token...")
    r = requests.post(
        f"{base}/v1/auth/exchange",
        json={"authorization_token": authorization_token, "verifier": verifier},
        headers=headers,
        timeout=30,
    )
    check(r)
    token = r.json()["access_token"]
    print(f"      token obtido (expires_in={r.json()['expires_in']}s)")

    # 4. sign the PDF
    print("[4/4] /v1/sign -> assinando o PDF...")
    pdf_b64 = base64.b64encode(pdf).decode()
    r = requests.post(
        f"{base}/v1/sign",
        json={
            "access_token": token,
            "documents": [{"id": "d1", "alias": "teste", "pdf_base64": pdf_b64}],
        },
        headers=headers,
        timeout=60,
    )
    check(r)
    signed_b64 = r.json()["signed"][0]["pdf_base64"]
    signed = base64.b64decode(signed_b64)

    with open(args.out, "wb") as f:
        f.write(signed)
    print(f"\nOK! PDF assinado salvo em {args.out} ({len(signed)} bytes, "
          f"header={signed[:5]!r}).")
    return 0


def run_birdid(args: argparse.Namespace, base: str, pdf: bytes, headers: dict) -> int:
    # 1. start: Bird ID returns a QR code (and may also push to the app)
    print("\n[1/4] /v1/birdid/auth/start -> gerando QR code...")
    r = check_birdid(requests.post(f"{base}/v1/birdid/auth/start", json={"cpf": args.cpf},
                                   headers=headers, timeout=30))
    start = r.json()
    state, auth_ttl = start["state"], int(start["auth_ttl"])
    print(f"      challenge={start['challenge']}  (confira este número no app Bird ID)")
    print(f"      push_dispatched={start['push_dispatched']}  auth_ttl={auth_ttl}s")
    print(f"      qr_code={start['qr_code']}")
    print_qr(start["qr_code"])

    # 2. poll until Bird's callback reaches the server and the JWT is swapped
    wait = min(args.timeout, auth_ttl)
    print(f"[2/4] /v1/birdid/auth/poll -> escaneie o QR no app Bird ID (até {wait}s)...")
    deadline = time.time() + wait
    while True:
        r = check_birdid(requests.get(f"{base}/v1/birdid/auth/poll", params={"state": state},
                                      headers=headers, timeout=30))
        body = r.json()
        status = body["status"]
        if status == "approved":
            print("      aprovado!")
            break
        if status == "denied":
            print(f"      RECUSADO: {body.get('reason')}", file=sys.stderr)
            return 1
        if status == "expired":
            print("      EXPIRADO: autorização vencida ou desconhecida.", file=sys.stderr)
            return 2
        if time.time() > deadline:
            print("      TIMEOUT aguardando aprovacao.", file=sys.stderr)
            return 2
        print("      pending... (nova tentativa em 3s)")
        time.sleep(3)

    # 3. exchange: hands out the access token stored by the callback, once
    print("[3/4] /v1/birdid/auth/exchange -> obtendo access token...")
    r = check_birdid(requests.post(f"{base}/v1/birdid/auth/exchange", json={"state": state},
                                   headers=headers, timeout=30))
    token = r.json()["access_token"]
    print(f"      token obtido (expires_in={r.json()['expires_in']}s)")

    # 4. sign the PDF
    print("[4/4] /v1/sign (provider=birdid) -> assinando o PDF...")
    pdf_b64 = base64.b64encode(pdf).decode()
    r = check_birdid(requests.post(
        f"{base}/v1/sign",
        json={
            "provider": "birdid",
            "access_token": token,
            "documents": [{"id": "d1", "alias": "teste", "pdf_base64": pdf_b64}],
        },
        headers=headers,
        timeout=60,
    ))
    signed = base64.b64decode(r.json()["signed"][0]["pdf_base64"])

    with open(args.out, "wb") as f:
        f.write(signed)
    print(f"\nOK! PDF assinado salvo em {args.out} ({len(signed)} bytes, "
          f"header={signed[:5]!r}).")
    print("Valide em https://validar.iti.gov.br")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("cpf", help="CPF of the certificate holder (digits only)")
    ap.add_argument("--provider", choices=["vidaas", "birdid"], default="vidaas",
                    help="signing provider flow to drive (default: vidaas)")
    ap.add_argument("--base", default="http://localhost:8080")
    ap.add_argument("--out", default="signed.pdf")
    ap.add_argument("--timeout", type=int, default=180, help="seconds to wait for approval")
    ap.add_argument("--token", help="THEMIS_API_TOKEN (or legacy ASSINADOR_API_TOKEN), sent as Authorization: Bearer")
    args = ap.parse_args()

    base = args.base.rstrip("/")
    headers = {"Authorization": f"Bearer {args.token}"} if args.token else {}
    pdf = build_minimal_pdf("Teste de assinatura - Themis")
    print(f"PDF de teste: {len(pdf)} bytes")

    if args.provider == "birdid":
        return run_birdid(args, base, pdf, headers)
    return run_vidaas(args, base, pdf, headers)


if __name__ == "__main__":
    sys.exit(main())
