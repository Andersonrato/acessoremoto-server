# Acesso Remoto — mudanças neste fork

Fork de [rustdesk/rustdesk-server](https://github.com/rustdesk/rustdesk-server), licença AGPL-3.0.
O código modificado fica público aqui, na branch `marca`.

## O que mudou

- `src/acesso.rs` (novo): o hbbs só deixa **iniciar** conexão quem está logado numa conta
  ligada no painel do Acesso Remoto. A cada 30 segundos busca no painel a lista de sha256
  dos tokens ativos (`ACESSO_URL`, cabeçalho `X-Segredo` com `ACESSO_SEGREDO`).
  - Sem `ACESSO_URL`, nada muda: o servidor se comporta como o original.
  - Painel fora do ar: vale a última lista boa. Se nunca carregou, recusa todos.
  - Tokens não aparecem no log.
- `src/rendezvous_server.rs`: `PunchHoleRequest` e `RequestRelay` passam por
  `acesso::verificar(token)`. Recusa com `PunchHoleResponse.other_failure` ou
  `RelayResponse.refuse_reason`, que o programa mostra ao técnico.
- `src/main.rs`: chama `acesso::iniciar()`.
- `src/troca_chave.rs` (novo) e `handle_listener_inner`: a conexão TCP na porta 21116 abre com a
  troca de chave assinada (esquema original, versão 0). O programa logado só manda o token depois
  dela; quem não quer cifrar ignora a mensagem e segue em claro.
- `Dockerfile.marca`: imagem com `hbbs` e `hbbr` deste fork.

O computador atendido (que só recebe conexões) nunca precisa de login.

## Testes

    cargo test --lib acesso
