// Tela de consentimento OAuth do Supabase Auth para o conector MCP "Base central DRS" do Claude.
// Valores públicos (URL do projeto e chave publicável) ficam em config.js. Nenhum segredo aqui.
// Login sem senha: link por e-mail (hoje os modelos de e-mail do Supabase trazem só o link;
// o campo de código fica pronto, recolhido, para quando o modelo passar a enviar {{ .Token }}). O cadastro é barrado no servidor por um hook
// que só aceita e-mails designados pela DRS.
// Segundo fator obrigatório (TOTP, rodada 10, T3; docs/48 do repositório do banco): depois do login, a pessoa
// cadastra o aplicativo autenticador (QR + código) ou digita o código, a CADA autorização, antes de a tela ler ou
// aprovar o pedido. O banco só aceita o token do conector se a troca do código OAuth acontecer até 15 minutos depois
// desse segundo fator (o token do servidor OAuth do Supabase sai sempre com aal1).
// Só a homologação pode dispensar esse passo, com EXIGIR_SEGUNDO_FATOR = false em config.js. Sem o valor, a tela exige.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.119.2";
import * as config from "./config.js";

const { SUPABASE_URL, SUPABASE_CHAVE_PUBLICAVEL } = config;
const EXIGE_MFA = config.EXIGIR_SEGUNDO_FATOR !== false;

// Só aprovamos clientes que devolvem para o Claude. Bloqueia cliente registrado por terceiros (phishing).
const RETORNOS_PERMITIDOS = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

const SECOES = ["login", "codigo", "mfa", "consentimento"];
const $ = (id) => document.getElementById(id);
const mostrar = (id) => { for (const s of SECOES) $(s).classList.toggle("oculto", s !== id); };
const erro = (msg) => { $("erro").textContent = msg || ""; };
const aviso = (msg) => { $("aviso").textContent = msg || ""; $("aviso").classList.toggle("oculto", !msg); };

const supabase = createClient(SUPABASE_URL, SUPABASE_CHAVE_PUBLICAVEL, {
  auth: { persistSession: true, detectSessionInUrl: true, flowType: "pkce" },
});

const params = new URLSearchParams(location.search);
const authorizationId = params.get("authorization_id");

// E-mail para o qual o acesso foi pedido (usado na confirmação do código).
let emailPedido = "";

// Segundo fator confirmado NESTA visita à tela (em memória: cada autorização pede o código de novo).
let mfaConfirmadoEm = 0;
let fatorId = null;
const MFA_VALIDO_MS = 10 * 60 * 1000;   // margem: o banco aceita até 15 min entre o código e a troca pelo token
const mfaValido = () => mfaConfirmadoEm > 0 && Date.now() - mfaConfirmadoEm < MFA_VALIDO_MS;

const MSG_NAO_DESIGNADO = "Este e-mail não está designado pela DRS. Fale com a TI da DRS.";
const MSG_LIMITE = "Muitos pedidos de acesso. Aguarde alguns minutos e tente de novo.";
const MSG_CODIGO = "Código inválido ou vencido. Peça um novo.";

function mensagemEnvio(e) {
  const codigo = String(e?.code || "");
  if (e?.status === 429 || codigo.includes("rate_limit")) return MSG_LIMITE;
  if (e?.status === 403 || codigo === "signup_disabled" || codigo.startsWith("hook_")) return MSG_NAO_DESIGNADO;
  return "Não foi possível enviar o acesso. Confira o e-mail e tente de novo.";
}

function mensagemCodigo(e) {
  const codigo = String(e?.code || "");
  if (e?.status === 429 || codigo.includes("rate_limit")) return MSG_LIMITE;
  return MSG_CODIGO;
}

async function carregar() {
  erro();
  const { data: s } = await supabase.auth.getSession();
  const temSessao = !!s.session;

  if (!authorizationId) {
    mostrar(null);
    aviso(temSessao
      ? "Acesso confirmado. Volte ao Claude, em Personalização › Conectores, e clique em Vincular na Base central DRS."
      : "Abra esta tela pelo botão Vincular da Base central DRS, no Claude.");
    return;
  }
  if (!/^[A-Za-z0-9_-]{8,200}$/.test(authorizationId)) {
    mostrar(null); aviso();
    erro("Pedido de autorização inválido. Volte ao Claude e clique em Vincular na Base central DRS de novo.");
    return;
  }
  if (!temSessao) { aviso(); mostrar("login"); return; }
  if (EXIGE_MFA && !mfaValido()) { await prepararMfa(); return; }   // antes de ler o pedido (que pode se autoaprovar)

  const { data, error } = await supabase.auth.oauth.getAuthorizationDetails(authorizationId);
  if (error) { erro("Não foi possível ler o pedido: " + error.message); mostrar("login"); return; }
  if (data.redirect_url) { location.assign(data.redirect_url); return; }   // já autorizado antes

  const retorno = String(data.redirect_uri || "");
  if (!RETORNOS_PERMITIDOS.some((r) => retorno.startsWith(r))) {
    await supabase.auth.oauth.denyAuthorization(authorizationId, { skipBrowserRedirect: true });
    mostrar(null); aviso();
    erro("Cliente não autorizado pela DRS (" + retorno + "). Pedido negado automaticamente.");
    return;
  }
  $("cliente").textContent = data.client?.name || data.client?.client_name || "Claude";
  $("usuario").textContent = data.user?.email || "";
  $("retorno").textContent = retorno;
  aviso();
  mostrar("consentimento");
}

async function prepararMfa() {
  erro(); aviso();
  $("mfa-codigo").value = "";
  const { data, error } = await supabase.auth.mfa.listFactors();
  if (error) { erro("Não foi possível ler o segundo fator: " + error.message); return; }
  const verificado = (data.totp || []).find((f) => f.status === "verified");
  if (verificado) {
    fatorId = verificado.id;
    $("mfa-cadastro").classList.add("oculto");
    $("mfa-verificar").classList.remove("oculto");
    mostrar("mfa");
    $("mfa-codigo").focus();
    return;
  }
  // Sem fator confirmado: tira cadastros que ficaram pela metade e começa um novo.
  for (const f of data.all || []) {
    if (f.factor_type === "totp" && f.status !== "verified") await supabase.auth.mfa.unenroll({ factorId: f.id });
  }
  const { data: novo, error: e2 } = await supabase.auth.mfa.enroll({
    factorType: "totp", friendlyName: "Base central DRS", issuer: "Base central DRS",
  });
  if (e2) { erro("Não foi possível começar o cadastro do segundo fator: " + e2.message); return; }
  fatorId = novo.id;
  $("mfa-qr").src = novo.totp.qr_code;
  $("mfa-chave").textContent = novo.totp.secret;
  $("mfa-verificar").classList.add("oculto");
  $("mfa-cadastro").classList.remove("oculto");
  mostrar("mfa");
}

$("mfa-confirmar").onclick = async () => {
  erro();
  const code = $("mfa-codigo").value.replace(/\s+/g, "");
  if (!/^[0-9]{6}$/.test(code)) { erro("Digite os 6 dígitos que aparecem no aplicativo autenticador."); return; }
  if (!fatorId) { await prepararMfa(); return; }
  $("mfa-confirmar").disabled = true;
  try {
    const { error } = await supabase.auth.mfa.challengeAndVerify({ factorId: fatorId, code });
    if (error) {
      erro(error.status === 429 || String(error.code || "").includes("rate_limit") ? MSG_LIMITE
        : "Código errado ou vencido. Confira se o relógio do celular está certo e digite o código que aparece agora.");
      return;
    }
    mfaConfirmadoEm = Date.now();
    $("mfa-chave").textContent = "";
    $("mfa-qr").removeAttribute("src");
    await carregar();
  } finally {
    $("mfa-confirmar").disabled = false;
  }
};

$("enviar").onclick = async () => {
  erro();
  const email = $("email").value.trim();
  if (!email || !$("email").checkValidity()) { erro("Digite um e-mail válido."); return; }
  $("enviar").disabled = true;
  try {
    const { error } = await supabase.auth.signInWithOtp({
      email,
      options: { shouldCreateUser: true, emailRedirectTo: location.href },   // hook no servidor barra e-mail não designado
    });
    if (error) { erro(mensagemEnvio(error)); return; }
    emailPedido = email;
    $("email-enviado").textContent = email;
    $("token").value = "";
    mostrar("codigo");
  } finally {
    $("enviar").disabled = false;
  }
};

$("confirmar").onclick = async () => {
  erro();
  const token = $("token").value.replace(/\s+/g, "");
  if (!/^[0-9]{6,10}$/.test(token)) { erro("Digite o código numérico que veio no e-mail."); return; }
  $("confirmar").disabled = true;
  try {
    const { error } = await supabase.auth.verifyOtp({ email: emailPedido, token, type: "email" });
    if (error) { erro(mensagemCodigo(error)); return; }
    await carregar();
  } finally {
    $("confirmar").disabled = false;
  }
};

$("trocar").onclick = () => {
  erro();
  emailPedido = "";
  $("token").value = "";
  mostrar("login");
  $("email").focus();
};

$("aprovar").onclick = async () => {
  erro();
  if (EXIGE_MFA) {
    const { data: nivel } = await supabase.auth.mfa.getAuthenticatorAssuranceLevel();
    if (nivel?.currentLevel !== "aal2" || !mfaValido()) {
      mfaConfirmadoEm = 0;
      await prepararMfa();
      erro("Digite de novo o código do aplicativo antes de autorizar.");
      return;
    }
  }
  const { error } = await supabase.auth.oauth.approveAuthorization(authorizationId);
  if (error) erro("Falha ao autorizar: " + error.message);
};
$("negar").onclick = async () => {
  const { error } = await supabase.auth.oauth.denyAuthorization(authorizationId);
  if (error) erro("Falha ao negar: " + error.message);
};

carregar();
