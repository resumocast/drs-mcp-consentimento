// Valores PUBLICOS do projeto de TESTE (org DRS Advogados - RDCT). Chave publicavel e feita para o navegador.
// Ao recriar na conta definitiva da DRS, trocar os dois valores.
// A chave publicavel nao da acesso a nada sozinha: o banco so responde a funcoes api.* com usuario designado.
export const SUPABASE_URL = "https://tyzuonrbzyzlkbswbnzl.supabase.co";
export const SUPABASE_CHAVE_PUBLICAVEL = "sb_publishable_yuilV0iZmotIm6TeH_MWGg_6-9LJLfr";
// Segundo fator (código do aplicativo) na autorização. false = dispensado, SÓ na homologação com dado fictício (pedido da
// TI, 22/12/2026). Na produção: true. Anda junto com rdct.exigencia_mfa no banco (docs/48 do repositório do banco).
export const EXIGIR_SEGUNDO_FATOR = false;
