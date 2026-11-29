//! Teste ao vivo do Bird ID, só com a biblioteca (sem o `themis-icp-server`).
//!
//! ```text
//! cargo run -p themis-icp --example birdid_live -- <CPF> \
//!     [--pdf in.pdf] [--out signed-birdid.pdf] [--port 8089] [--timeout 300]
//! ```
//!
//! Configuração só pelo ambiente (`BirdIdConfig::from_env`): `BIRDID_CLIENT_ID`,
//! `BIRDID_CLIENT_SECRET`, `BIRDID_CALLBACK_URL` e, para homologação,
//! `BIRDID_BASE_URL` + `BIRDID_PORTAL_URL`. O `BIRDID_CALLBACK_URL` tem de
//! chegar a esta máquina (ex.: `ngrok http 8089`, e então
//! `BIRDID_CALLBACK_URL=https://<host>/v1/birdid/callback`).
//!
//! Fluxo: abre a autorização → mostra o desafio e o QR code → espera o
//! callback num servidor HTTP mínimo em `127.0.0.1:<port>` → troca o JWT pelo
//! access token → assina o PDF → confere a assinatura → grava `--out`.
//!
//! Nunca imprime o JWT, o access token nem o `client_secret`.

use std::fmt::Display;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use themis_icp::{
    verify_integrity, BirdIdCallback, BirdIdConfig, BirdIdOutcome, BirdIdSigner,
    DocumentSigningError, DocumentSigningPort, SigningError, UnsignedDocument,
};
use der::Decode;
use lopdf::content::{Content, Operation};
use lopdf::{dictionary, Document, Object, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};

/// Validade pedida para o access token: 7 dias, como no servidor.
const TOKEN_LIFETIME_SECS: u32 = 604_800;
/// Maior requisição HTTP aceita no callback (cabeçalhos + corpo).
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// Tempo máximo para ler uma requisição depois de aceitar a conexão.
const READ_TIMEOUT: Duration = Duration::from_secs(10);

const CREDITS_HINT: &str = "O titular precisa ter créditos de assinatura no Bird ID";
const USAGE: &str = "uso: cargo run -p themis-icp --example birdid_live -- <CPF> \
[--pdf in.pdf] [--out signed-birdid.pdf] [--port 8089] [--timeout 300]";

struct Args {
    cpf: String,
    pdf: Option<PathBuf>,
    out: PathBuf,
    port: u16,
    timeout_secs: u64,
}

fn parse_args() -> Result<Args, String> {
    let mut cpf = None;
    let mut pdf = None;
    let mut out = PathBuf::from("signed-birdid.pdf");
    let mut port = 8089;
    let mut timeout_secs = 300;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .ok_or_else(|| format!("{flag} precisa de um valor"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "--pdf" => pdf = Some(PathBuf::from(value("--pdf")?)),
            "--out" => out = PathBuf::from(value("--out")?),
            "--port" => {
                port = value("--port")?
                    .parse()
                    .map_err(|_| "--port inválida".to_owned())?
            }
            "--timeout" => {
                timeout_secs = value("--timeout")?
                    .parse()
                    .map_err(|_| "--timeout inválido".to_owned())?
            }
            flag if flag.starts_with("--") => return Err(format!("opção desconhecida: {flag}")),
            _ if cpf.is_none() => cpf = Some(arg),
            _ => return Err(format!("argumento a mais\n{USAGE}")),
        }
    }
    let cpf = cpf.ok_or_else(|| USAGE.to_owned())?;
    Ok(Args {
        cpf,
        pdf,
        out,
        port,
        timeout_secs,
    })
}

#[tokio::main]
async fn main() -> ExitCode {
    // Só avisos da biblioteca (ex.: push que falhou); nenhum deles traz segredo.
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(std::io::stderr)
        .init();

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("erro: {message}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<(), String> {
    let args = parse_args()?;
    let cfg = BirdIdConfig::from_env().map_err(signing_msg)?;
    let callback_path = reqwest::Url::parse(&cfg.callback_url)
        .map_err(|e| format!("BIRDID_CALLBACK_URL inválida: {e}"))?
        .path()
        .to_owned();
    println!("API Bird ID: {}", cfg.api_base_url);
    println!("Callback:    {} (POST {callback_path})", cfg.callback_url);

    let pdf_bytes = match &args.pdf {
        Some(path) => std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?,
        None => sample_pdf()?,
    };

    // Escuta ANTES de abrir a autorização: o callback pode chegar logo.
    let listener = TcpListener::bind(("127.0.0.1", args.port))
        .await
        .map_err(|e| format!("não consegui escutar em 127.0.0.1:{}: {e}", args.port))?;
    println!(
        "Escutando em http://127.0.0.1:{} (exponha com: ngrok http {})",
        args.port, args.port
    );

    let signer = BirdIdSigner::new(cfg);
    let auth = signer
        .begin_authorization(&args.cpf, TOKEN_LIFETIME_SECS)
        .await
        .map_err(signing_msg)?;

    println!();
    println!("Desafio (confira no app): {}", auth.challenge);
    println!("QR code: {}", auth.qr_code);
    show_qr(&auth.qr_code);
    if auth.push_dispatched {
        println!("Push enviado ao app Bird ID do titular.");
    }

    let wait = Duration::from_secs(args.timeout_secs.min(u64::from(auth.auth_ttl)));
    println!("Aguardando autorização por até {} s...", wait.as_secs());
    let token = timeout(
        wait,
        wait_for_callback(&listener, &callback_path, &auth.short_token),
    )
    .await
    .map_err(|_| {
        format!(
            "tempo esgotado ({} s) sem callback aprovado; confira o ngrok e o BIRDID_CALLBACK_URL",
            wait.as_secs()
        )
    })??;
    println!("Callback aprovado; trocando o token...");

    let access = signer
        .exchange(&token, &args.cpf)
        .await
        .map_err(signing_msg)?;
    println!("Access token obtido (validade {} s).", access.expires_in);

    let document = UnsignedDocument {
        id: "1".to_owned(),
        alias: "birdid-live".to_owned(),
        pdf_bytes,
    };
    let started = Instant::now();
    let signed = signer
        .sign_documents(&access.value, vec![document])
        .await
        .map_err(document_msg)?
        .pop()
        .ok_or("o provedor não devolveu documento")?;
    println!("Assinado em {:.1} s.", started.elapsed().as_secs_f64());

    let report = verify_integrity(&signed.signed_pdf_bytes)
        .map_err(|e| format!("a assinatura gerada não confere: {e}"))?;
    std::fs::write(&args.out, &signed.signed_pdf_bytes)
        .map_err(|e| format!("{}: {e}", args.out.display()))?;

    println!();
    println!("Gravado: {}", args.out.display());
    println!(
        "  /Filter {}  /SubFilter {}",
        report.filter, report.sub_filter
    );
    println!(
        "  ByteRange {:?} (cobre o arquivo todo: {})",
        report.byte_range, report.covers_whole_file
    );
    println!(
        "  Política: {}",
        report.policy_oid.as_deref().unwrap_or("(nenhuma)")
    );
    println!(
        "  Atributos assinados: {}",
        report.signed_attribute_oids.join(", ")
    );
    // Só a validade: o subject do certificado traz nome e CPF.
    match x509_cert::Certificate::from_der(&report.signer_certificate_der) {
        Ok(cert) => println!(
            "  Certificado válido de {} até {}",
            cert.tbs_certificate.validity.not_before, cert.tbs_certificate.validity.not_after
        ),
        Err(e) => println!("  Certificado embutido ilegível: {e}"),
    }
    println!();
    println!("Valide em https://validar.iti.gov.br");
    Ok(())
}

/// Aceita conexões até chegar um callback aprovado para `short_token`; devolve o JWT.
async fn wait_for_callback(
    listener: &TcpListener,
    path: &str,
    short_token: &str,
) -> Result<String, String> {
    loop {
        let (mut stream, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("falha ao aceitar conexão: {e}"))?;
        let request = match timeout(READ_TIMEOUT, read_request(&mut stream)).await {
            Ok(Ok(request)) => request,
            Ok(Err(e)) => {
                eprintln!("requisição de {peer} descartada: {e}");
                continue;
            }
            Err(_) => {
                eprintln!("requisição de {peer} descartada: leitura lenta demais");
                continue;
            }
        };

        // A query string (se houver) não conta para casar o caminho.
        let request_path = request.target.split('?').next().unwrap_or_default();
        if request.method != "POST" || request_path != path {
            eprintln!("{} {request_path}: ignorado (404)", request.method);
            respond(&mut stream, "404 Not Found", "{}").await;
            continue;
        }
        respond(&mut stream, "200 OK", "{}").await;

        let callback: BirdIdCallback = match serde_json::from_slice(&request.body) {
            Ok(callback) => callback,
            Err(_) => {
                eprintln!("callback ignorado: corpo não é JSON válido");
                continue;
            }
        };
        match callback.outcome() {
            BirdIdOutcome::Approved {
                short_token: received,
                token,
            } if received == short_token => return Ok(token),
            BirdIdOutcome::Approved { .. } => {
                eprintln!("callback ignorado: é de outra autorização");
            }
            BirdIdOutcome::Invalid(reason) => eprintln!("callback ignorado: {reason}"),
            _ => eprintln!("callback ignorado"),
        }
    }
}

struct Request {
    method: String,
    target: String,
    body: Vec<u8>,
}

/// Lê uma requisição HTTP/1.1 simples: linha inicial, cabeçalhos e corpo pelo
/// `Content-Length` (sem `chunked`, que o Bird ID não usa no callback).
async fn read_request(stream: &mut TcpStream) -> Result<Request, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_REQUEST_BYTES {
            return Err("cabeçalhos grandes demais".into());
        }
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("conexão fechada antes do fim dos cabeçalhos".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| "cabeçalhos não são UTF-8")?;
    let mut lines = head.split("\r\n");
    let mut start = lines.next().unwrap_or_default().split_whitespace();
    let method = start.next().unwrap_or_default().to_owned();
    let target = start.next().unwrap_or_default().to_owned();
    let content_length = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>())
        .transpose()
        .map_err(|_| "Content-Length inválido")?
        .unwrap_or(0);
    if content_length > MAX_REQUEST_BYTES {
        return Err("corpo grande demais".into());
    }

    let mut body = buf.split_off(header_end);
    while body.len() < content_length {
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("conexão fechada antes do fim do corpo".into());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    Ok(Request {
        method,
        target,
        body,
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn respond(stream: &mut TcpStream, status: &str, body: &str) {
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    // Falha ao responder não muda nada para nós: o corpo já foi lido.
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// QR code no terminal com o `qrencode`, se estiver instalado.
fn show_qr(link: &str) {
    let shown = Command::new("qrencode")
        .args(["-t", "UTF8", "-m", "1", link])
        .stdin(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !shown {
        println!("(instale o qrencode para ver o QR code aqui, ou gere-o a partir do link acima)");
    }
}

fn signing_msg(err: SigningError) -> String {
    with_hint(&err, matches!(err, SigningError::InsufficientCredits(_)))
}

fn document_msg(err: DocumentSigningError) -> String {
    with_hint(
        &err,
        matches!(err, DocumentSigningError::InsufficientCredits(_)),
    )
}

/// Só o `Display` (português, sem o corpo do provedor) e, para falta de
/// créditos, a dica.
fn with_hint(err: &dyn Display, credits: bool) -> String {
    if credits {
        format!("{err}\n{CREDITS_HINT}")
    } else {
        err.to_string()
    }
}

/// PDF de uma página para quando não há `--pdf`.
fn sample_pdf() -> Result<Vec<u8>, String> {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let content = Content {
        operations: vec![
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec!["F1".into(), 24.into()]),
            Operation::new("Td", vec![100.into(), 600.into()]),
            Operation::new("Tj", vec![Object::string_literal("Teste Bird ID")]),
            Operation::new("ET", vec![]),
        ],
    };
    let encoded = content.encode().map_err(|e| e.to_string())?;
    let content_id = doc.add_object(Stream::new(dictionary! {}, encoded));
    let page_id = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "Contents" => content_id,
    });
    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![page_id.into()],
            "Count" => 1,
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font_id } },
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        }),
    );
    let catalog_id = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages_id });
    doc.trailer.set("Root", catalog_id);
    let mut out = Vec::new();
    doc.save_to(&mut out).map_err(|e| e.to_string())?;
    Ok(out)
}
