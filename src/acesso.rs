//! Acesso Remoto: só deixa iniciar conexão quem está logado numa conta ligada no painel.
//!
//! A cada 30 segundos busca no painel (`ACESSO_URL`, cabeçalho `X-Segredo: ACESSO_SEGREDO`)
//! a lista de sha256 dos tokens ativos. Sem `ACESSO_URL`, não bloqueia nada (igual ao original).
//! Painel fora do ar: mantém a última lista boa; se nunca carregou, recusa todos.
//! Token fora da lista: antes de recusar, consulta o painel na hora (conta religada ou login
//! recém-feito entram sem esperar os 30 s), no máximo uma vez a cada `MIN_ENTRE_CONSULTAS`.
//! Tokens nunca vão para o log.

use hbb_common::log;
use std::collections::HashSet;
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

pub const MSG_SEM_LOGIN: &str = "Entre na sua conta para conectar (Configurações → Conta).";
/// Token fora da lista: o técnico entrou em outro PC (o login novo apaga a sessão anterior)
/// ou foi desligado no painel. Ao entrar de novo, o painel diz qual dos dois.
pub const MSG_DESLIGADO: &str = "Sua sessão terminou: você entrou em outro computador ou seu acesso foi desligado. Entre na sua conta de novo (Configurações → Conta).";
pub const MSG_INDISPONIVEL: &str =
    "Servidor de contas indisponível. Tente de novo em alguns instantes.";

const INTERVALO: Duration = Duration::from_secs(30);
/// Intervalo mínimo entre consultas extras (feitas por causa de um token desconhecido).
const MIN_ENTRE_CONSULTAS: Duration = Duration::from_secs(2);
/// Quanto a consulta extra pode segurar a resposta da conexão.
const TEMPO_CONSULTA: u64 = 3;

#[derive(Default)]
pub struct Acesso {
    hashes: HashSet<String>,
    carregado: bool,
}

impl Acesso {
    pub fn decisao(&self, token: &str) -> Result<(), &'static str> {
        if token.is_empty() {
            return Err(MSG_SEM_LOGIN);
        }
        if !self.carregado {
            return Err(MSG_INDISPONIVEL);
        }
        if self.hashes.contains(&sha256_hex(token)) {
            Ok(())
        } else {
            Err(MSG_DESLIGADO)
        }
    }

    /// Troca a lista pela da resposta do painel. JSON inválido mantém a anterior.
    pub fn atualizar(&mut self, resposta_json: &str) -> bool {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(resposta_json) else {
            return false;
        };
        let Some(lista) = v.get("hashes").and_then(|h| h.as_array()) else {
            return false;
        };
        let mut novos = HashSet::with_capacity(lista.len());
        for h in lista {
            let Some(s) = h.as_str() else {
                return false;
            };
            novos.insert(s.to_owned());
        }
        self.hashes = novos;
        self.carregado = true;
        true
    }
}

pub fn sha256_hex(texto: &str) -> String {
    let d = sodiumoxide::crypto::hash::sha256::hash(texto.as_bytes());
    d.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// `None`: sem `ACESSO_URL`, nada é bloqueado.
static ESTADO: RwLock<Option<Acesso>> = RwLock::new(None);

/// URL e segredo do painel, guardados no `iniciar` para a consulta na hora.
static PAINEL: OnceLock<(String, String)> = OnceLock::new();
/// Quando foi a última consulta extra.
static ULTIMA_CONSULTA: Mutex<Option<Instant>> = Mutex::new(None);

fn verificar_em(estado: &RwLock<Option<Acesso>>, token: &str) -> Result<(), &'static str> {
    match estado.read() {
        Ok(g) => match g.as_ref() {
            None => Ok(()),
            Some(a) => a.decisao(token),
        },
        Err(_) => Err(MSG_INDISPONIVEL),
    }
}

fn pode_consultar(ultima: Option<Instant>, agora: Instant) -> bool {
    ultima.map_or(true, |u| agora.duration_since(u) >= MIN_ENTRE_CONSULTAS)
}

/// Reserva a vez de consultar o painel; `false` se outra consulta foi feita há pouco.
fn reservar_consulta(limite: &Mutex<Option<Instant>>) -> bool {
    let Ok(mut u) = limite.lock() else {
        return false;
    };
    let agora = Instant::now();
    if pode_consultar(*u, agora) {
        *u = Some(agora);
        true
    } else {
        false
    }
}

async fn verificar_na_hora_em(
    estado: &RwLock<Option<Acesso>>,
    limite: &Mutex<Option<Instant>>,
    url: &str,
    segredo: &str,
    token: &str,
) -> Result<(), &'static str> {
    let r = verificar_em(estado, token);
    if r != Err(MSG_DESLIGADO) || !reservar_consulta(limite) {
        return r;
    }
    let (url_c, seg_c) = (url.to_owned(), segredo.to_owned());
    let corpo = hbb_common::tokio::task::spawn_blocking(move || pedir(&url_c, &seg_c, TEMPO_CONSULTA))
        .await
        .ok()
        .flatten();
    if let Some(corpo) = corpo {
        if let Ok(mut g) = estado.write() {
            if let Some(a) = g.as_mut() {
                a.atualizar(&corpo);
            }
        }
    }
    verificar_em(estado, token)
}

/// Decide um pedido de conexão. Usado no `PunchHoleRequest` e no `RequestRelay`.
pub async fn verificar(token: &str) -> Result<(), &'static str> {
    match PAINEL.get() {
        Some((url, segredo)) => verificar_na_hora_em(&ESTADO, &ULTIMA_CONSULTA, url, segredo, token).await,
        None => verificar_em(&ESTADO, token),
    }
}

/// Lê `ACESSO_URL` e `ACESSO_SEGREDO` e inicia a busca da lista a cada 30 segundos.
pub fn iniciar() {
    let url = std::env::var("ACESSO_URL").unwrap_or_default();
    if url.is_empty() {
        log::warn!("ACESSO_URL vazia: o hbbs NÃO exige login (comportamento original)");
        return;
    }
    let segredo = std::env::var("ACESSO_SEGREDO").unwrap_or_default();
    let _ = PAINEL.set((url.clone(), segredo.clone()));
    if let Ok(mut g) = ESTADO.write() {
        *g = Some(Acesso::default());
    }
    log::info!("Acesso: exigindo login; lista em {url} a cada {}s", INTERVALO.as_secs());
    std::thread::spawn(move || {
        let mut ultimo_ok: Option<bool> = None;
        loop {
            let ok = buscar(&url, &segredo);
            if ultimo_ok != Some(ok) {
                if ok {
                    let n = ESTADO.read().map(|g| g.as_ref().map_or(0, |a| a.hashes.len())).unwrap_or(0);
                    log::info!("Acesso: lista de sessões carregada do painel ({n} sessões)");
                } else if ESTADO.read().map(|g| g.as_ref().map_or(false, |a| a.carregado)).unwrap_or(false) {
                    log::warn!("Acesso: painel não respondeu; mantendo a última lista boa");
                } else {
                    log::warn!("Acesso: painel não respondeu e não há lista; recusando todas as conexões");
                }
                ultimo_ok = Some(ok);
            }
            std::thread::sleep(INTERVALO);
        }
    });
}

/// Pede a lista ao painel; `None` se não respondeu 200.
fn pedir(url: &str, segredo: &str, tempo: u64) -> Option<String> {
    let resp = match minreq::get(url).with_header("X-Segredo", segredo).with_timeout(tempo).send() {
        Ok(r) if r.status_code == 200 => r,
        _ => return None,
    };
    resp.as_str().ok().map(str::to_owned)
}

fn buscar(url: &str, segredo: &str) -> bool {
    let Some(corpo) = pedir(url, segredo, 10) else {
        return false;
    };
    match ESTADO.write() {
        Ok(mut g) => g.as_mut().map_or(false, |a| a.atualizar(&corpo)),
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn com(hashes: &[&str]) -> Acesso {
        let mut a = Acesso::default();
        let lista: Vec<String> = hashes.iter().map(|h| format!("\"{h}\"")).collect();
        assert!(a.atualizar(&format!("{{\"hashes\": [{}]}}", lista.join(","))));
        a
    }

    #[test]
    fn sha256_igual_ao_do_painel() {
        // hashlib.sha256(b"abc").hexdigest()
        assert_eq!(
            sha256_hex("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn token_fora_da_lista_explica_os_dois_casos() {
        // O hbbs não distingue token substituído (login em outro PC) de técnico desligado.
        let a = com(&["x"]);
        let msg = a.decisao("tok-velho").unwrap_err();
        assert!(msg.contains("outro computador"), "{msg}");
        assert!(msg.contains("desligado"), "{msg}");
        // O programa (branding, src/client.rs) não tenta de novo quando vê este trecho.
        assert!(msg.contains("Entre na sua conta"), "{msg}");
    }

    #[test]
    fn token_vazio_e_sem_login() {
        let a = com(&[]);
        assert_eq!(a.decisao(""), Err(MSG_SEM_LOGIN));
        assert_eq!(Acesso::default().decisao(""), Err(MSG_SEM_LOGIN));
    }

    #[test]
    fn antes_de_carregar_recusa_todos() {
        let a = Acesso::default();
        assert_eq!(a.decisao("qualquer"), Err(MSG_INDISPONIVEL));
    }

    #[test]
    fn hash_na_lista_permite() {
        let a = com(&[&sha256_hex("tok-1")]);
        assert_eq!(a.decisao("tok-1"), Ok(()));
        assert_eq!(a.decisao("tok-2"), Err(MSG_DESLIGADO));
    }

    #[test]
    fn json_invalido_mantem_lista_anterior() {
        let mut a = com(&[&sha256_hex("tok-1")]);
        assert!(!a.atualizar("<html>erro</html>"));
        assert!(!a.atualizar("{\"hashes\": \"x\"}"));
        assert!(!a.atualizar("{\"outra\": []}"));
        assert!(!a.atualizar("{\"hashes\": [1, 2]}"));
        assert_eq!(a.decisao("tok-1"), Ok(()));
    }

    #[test]
    fn json_invalido_antes_de_carregar_continua_recusando() {
        let mut a = Acesso::default();
        assert!(!a.atualizar("nada"));
        assert_eq!(a.decisao("tok-1"), Err(MSG_INDISPONIVEL));
    }

    #[test]
    fn lista_nova_tira_quem_saiu() {
        let mut a = com(&[&sha256_hex("tok-1"), &sha256_hex("tok-2")]);
        assert!(a.atualizar(&format!("{{\"hashes\": [\"{}\"]}}", sha256_hex("tok-2"))));
        assert_eq!(a.decisao("tok-1"), Err(MSG_DESLIGADO));
        assert_eq!(a.decisao("tok-2"), Ok(()));
    }

    #[test]
    fn lista_vazia_carregada_recusa_como_desligado() {
        let a = com(&[]);
        assert_eq!(a.decisao("tok-1"), Err(MSG_DESLIGADO));
    }

    // --- consulta na hora quando o token não está na lista (religar conta, login novo) ---

    /// Painel de mentira: responde `corpo` a cada pedido e conta quantos pedidos chegaram.
    fn painel_falso(corpo: String) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/api/interno/sessoes", l.local_addr().unwrap());
        let n = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let n2 = n.clone();
        std::thread::spawn(move || {
            for c in l.incoming() {
                let Ok(mut c) = c else { continue };
                let mut buf = [0u8; 2048];
                let _ = c.read(&mut buf);
                n2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let r = format!(
                    "HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: {}
Connection: close

{}",
                    corpo.len(),
                    corpo
                );
                let _ = c.write_all(r.as_bytes());
            }
        });
        (url, n)
    }

    fn rodar<F: std::future::Future>(f: F) -> F::Output {
        hbb_common::tokio::runtime::Runtime::new().unwrap().block_on(f)
    }

    #[test]
    fn token_novo_no_painel_entra_sem_esperar_30s() {
        // A lista do hbbs ainda é a antiga, mas o painel já tem o token (conta religada).
        let (url, pedidos) = painel_falso(format!("{{\"hashes\": [\"{}\"]}}", sha256_hex("tok-novo")));
        let estado = RwLock::new(Some(com(&[])));
        let limite = Mutex::new(None);
        let r = rodar(verificar_na_hora_em(&estado, &limite, &url, "s", "tok-novo"));
        assert_eq!(r, Ok(()));
        assert_eq!(pedidos.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn token_que_o_painel_tambem_nao_tem_continua_recusado() {
        let (url, _) = painel_falso("{\"hashes\": []}".to_owned());
        let estado = RwLock::new(Some(com(&[])));
        let limite = Mutex::new(None);
        let r = rodar(verificar_na_hora_em(&estado, &limite, &url, "s", "tok-x"));
        assert_eq!(r, Err(MSG_DESLIGADO));
    }

    #[test]
    fn token_conhecido_nao_consulta_o_painel() {
        let (url, pedidos) = painel_falso("{\"hashes\": []}".to_owned());
        let estado = RwLock::new(Some(com(&[&sha256_hex("tok-1")])));
        let limite = Mutex::new(None);
        assert_eq!(rodar(verificar_na_hora_em(&estado, &limite, &url, "s", "tok-1")), Ok(()));
        assert_eq!(pedidos.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn token_vazio_nao_consulta_o_painel() {
        let (url, pedidos) = painel_falso("{\"hashes\": []}".to_owned());
        let estado = RwLock::new(Some(com(&[])));
        let limite = Mutex::new(None);
        assert_eq!(rodar(verificar_na_hora_em(&estado, &limite, &url, "s", "")), Err(MSG_SEM_LOGIN));
        assert_eq!(pedidos.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn varios_tokens_falsos_seguidos_fazem_no_maximo_uma_consulta() {
        // Quem manda tokens inventados em sequência não consegue martelar o painel.
        let (url, pedidos) = painel_falso("{\"hashes\": []}".to_owned());
        let estado = RwLock::new(Some(com(&[])));
        let limite = Mutex::new(None);
        for i in 0..20 {
            let r = rodar(verificar_na_hora_em(&estado, &limite, &url, "s", &format!("falso-{i}")));
            assert_eq!(r, Err(MSG_DESLIGADO));
        }
        assert_eq!(pedidos.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[test]
    fn painel_fora_do_ar_na_consulta_mantem_a_lista() {
        let estado = RwLock::new(Some(com(&[&sha256_hex("tok-1")])));
        let limite = Mutex::new(None);
        let url = "http://127.0.0.1:9/nada";
        assert_eq!(rodar(verificar_na_hora_em(&estado, &limite, url, "s", "tok-2")), Err(MSG_DESLIGADO));
        assert_eq!(rodar(verificar_na_hora_em(&estado, &limite, url, "s", "tok-1")), Ok(()));
    }

    #[test]
    fn pode_consultar_de_novo_depois_do_intervalo() {
        let t0 = Instant::now();
        assert!(pode_consultar(None, t0));
        assert!(!pode_consultar(Some(t0), t0 + Duration::from_millis(500)));
        assert!(pode_consultar(Some(t0), t0 + MIN_ENTRE_CONSULTAS));
    }
}
