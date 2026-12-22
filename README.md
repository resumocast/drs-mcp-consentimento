# Tela de autorização do MCP (Base central DRS · teste)

Página estática usada pelo servidor OAuth do Supabase para o usuário autorizar o Claude. Não contém segredo: a chave é a publicável, feita para o navegador. Código-fonte em resumocast/banco-de-dados-drs-mcp (privado).

## Segundo fator (TOTP)

**Dispensado na homologação** (pedido da TI, 22/12/2026) por `EXIGIR_SEGUNDO_FATOR = false` em `config.js`. Para voltar a exigir, e sempre na produção: `true`. Sem o valor, a tela exige. O texto abaixo descreve a tela com a exigência ligada.

Depois do link por e-mail, a tela pede o segundo fator **a cada autorização**: na primeira vez, cadastro do aplicativo autenticador (QR ou chave + código de 6 dígitos); depois, só o código. Só então lê e aprova o pedido do Claude. O banco recusa o token do conector sem esse segundo fator quando a exigência estiver ligada (`rdct.exigencia_mfa`; passo a passo no `docs/48` do repositório do banco).
