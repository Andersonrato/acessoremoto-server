//! Acesso Remoto: só deixa iniciar conexão quem está logado numa conta ligada no painel.
//!
//! A cada 30 segundos busca no painel (`ACESSO_URL`, cabeçalho `X-Segredo: ACESSO_SEGREDO`)
//! a lista de sha256 dos tokens ativos. Sem `ACESSO_URL`, não bloqueia nada (igual ao original).
//! Painel fora do ar: mantém a última lista boa; se nunca carregou, recusa todos.
//! Tokens nunca vão para o log.

use hbb_common::log;
use std::collections::HashSet;
use std::sync::RwLock;
use std::time::Duration;

pub const MSG_SEM_LOGIN: &str = "Entre na sua conta para conectar (Configurações → Conta).";
/// Token fora da lista: o técnico entrou em outro PC (o login novo apaga a sessão anterior)
/// ou foi desligado no painel. Ao entrar de novo, o painel diz qual dos dois.
pub const MSG_DESLIGADO: &str = "Sua sessão terminou: você entrou em outro computador ou seu acesso foi desligado. Entre na sua conta de novo (Configurações → Conta).";
pub const MSG_INDISPONIVEL: &str =
    "Servidor de contas indisponível. Tente de novo em alguns instantes.";

const INTERVALO: Duration = Duration::from_secs(30);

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

/// Decide um pedido de conexão. Usado no `PunchHoleRequest` e no `RequestRelay`.
pub fn verificar(token: &str) -> Result<(), &'static str> {
    match ESTADO.read() {
        Ok(g) => match g.as_ref() {
            None => Ok(()),
            Some(a) => a.decisao(token),
        },
        Err(_) => Err(MSG_INDISPONIVEL),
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

fn buscar(url: &str, segredo: &str) -> bool {
    let resp = match minreq::get(url)
        .with_header("X-Segredo", segredo)
        .with_timeout(10)
        .send()
    {
        Ok(r) if r.status_code == 200 => r,
        _ => return false,
    };
    let Ok(corpo) = resp.as_str() else {
        return false;
    };
    match ESTADO.write() {
        Ok(mut g) => g.as_mut().map_or(false, |a| a.atualizar(corpo)),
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
}
