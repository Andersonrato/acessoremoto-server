//! Acesso Remoto: metade do servidor da troca de chave (esquema original, versão 0).
//!
//! O programa só manda o token da conta depois de cifrar a conexão TCP com o hbbs: espera que o
//! servidor abra com um `KeyExchange` assinado com a chave do servidor (`-k`). O hbbs original
//! não fazia isso, e o programa logado desistia depois de 18 s ("Failed to secure tcp").
//! Quem não quer cifrar ignora a mensagem (`get_next_nonkeyexchange_msg` no programa).

use hbb_common::rendezvous_proto::*;
use sodiumoxide::crypto::{box_, secretbox::Key, sign};

/// Primeira mensagem do servidor: a chave pública efêmera, assinada. Devolve também a chave
/// secreta efêmera, usada para abrir a resposta.
pub fn mensagem_inicial(sk: &sign::SecretKey) -> (RendezvousMessage, box_::SecretKey) {
    // Chave X25519 canônica tem o bit alto zerado; o programa leria o bit ligado como pedido da
    // versão 1, que este servidor não fala.
    let (pk, nossa_sk) = loop {
        let (pk, s) = box_::gen_keypair();
        if pk.0[31] & 0x80 == 0 {
            break (pk, s);
        }
    };
    let mut msg = RendezvousMessage::new();
    msg.set_key_exchange(KeyExchange {
        keys: vec![sign::sign(&pk.0, sk).into()],
        ..Default::default()
    });
    (msg, nossa_sk)
}

/// Se `msg` for a resposta do programa à troca de chave, devolve a chave da conexão.
pub fn concluir(msg: &RendezvousMessage, nossa_sk: &box_::SecretKey) -> Option<Key> {
    let Some(rendezvous_message::Union::KeyExchange(ex)) = &msg.union else {
        return None;
    };
    if ex.keys.len() != 2 {
        return None;
    }
    let pk = box_::PublicKey::from_slice(&ex.keys[0])?;
    let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
    let chave = box_::open(&ex.keys[1], &nonce, &pk, nossa_sk).ok()?;
    Key::from_slice(&chave)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sodiumoxide::crypto::secretbox;

    /// O que o programa faz em `key_exchange` (cliente/src/common.rs), versão 0.
    fn lado_do_programa(ex: &KeyExchange, pk_servidor: &sign::PublicKey) -> (RendezvousMessage, Key) {
        assert_eq!(ex.keys.len(), 1);
        let pk_b = sign::verify(&ex.keys[0], pk_servidor).expect("assinatura");
        assert_eq!(pk_b.len(), 32);
        // bit alto ligado ou signed_params exigiriam os parâmetros assinados da versão 1
        assert_eq!(pk_b[31] & 0x80, 0);
        // o proto deste servidor não tem `version` nem `signed_params`: no programa ficam 0 e
        // vazio, que é o esquema original
        let mut b = [0u8; 32];
        b.copy_from_slice(&pk_b);
        let (nossa_pk, nossa_sk) = box_::gen_keypair();
        let chave = secretbox::gen_key();
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let selada = box_::seal(&chave.0, &nonce, &box_::PublicKey(b), &nossa_sk);
        let mut m = RendezvousMessage::new();
        m.set_key_exchange(KeyExchange {
            keys: vec![nossa_pk.0.to_vec().into(), selada.into()],
            ..Default::default()
        });
        (m, chave)
    }

    #[test]
    fn programa_e_servidor_chegam_na_mesma_chave() {
        let (pk, sk) = sign::gen_keypair();
        for _ in 0..20 {
            let (inicial, nossa_sk) = mensagem_inicial(&sk);
            let ex = match &inicial.union {
                Some(rendezvous_message::Union::KeyExchange(ex)) => ex.clone(),
                _ => panic!("não é KeyExchange"),
            };
            let (resposta, chave_programa) = lado_do_programa(&ex, &pk);
            assert_eq!(concluir(&resposta, &nossa_sk), Some(chave_programa));
        }
    }

    #[test]
    fn outra_mensagem_nao_conclui() {
        let (_, sk) = sign::gen_keypair();
        let (_, nossa_sk) = mensagem_inicial(&sk);
        let mut m = RendezvousMessage::new();
        m.set_punch_hole_request(PunchHoleRequest::new());
        assert_eq!(concluir(&m, &nossa_sk), None);
    }

    #[test]
    fn resposta_adulterada_nao_conclui() {
        let (pk, sk) = sign::gen_keypair();
        let (inicial, nossa_sk) = mensagem_inicial(&sk);
        let ex = match &inicial.union {
            Some(rendezvous_message::Union::KeyExchange(ex)) => ex.clone(),
            _ => panic!(),
        };
        let (mut resposta, _) = lado_do_programa(&ex, &pk);
        if let Some(rendezvous_message::Union::KeyExchange(r)) = resposta.union.as_mut() {
            let mut v = r.keys[1].to_vec();
            v[0] ^= 1;
            r.keys[1] = v.into();
        }
        assert_eq!(concluir(&resposta, &nossa_sk), None);
        let mut vazia = RendezvousMessage::new();
        vazia.set_key_exchange(KeyExchange::new());
        assert_eq!(concluir(&vazia, &nossa_sk), None);
    }
}
