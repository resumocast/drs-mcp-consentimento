// Tela de consentimento OAuth do Supabase Auth para o conector MCP "Base central DRS" do Claude.
// Valores públicos (URL do projeto e chave publicável) ficam em config.js. Nenhum segredo aqui.
// Login sem senha: link por e-mail (hoje os modelos de e-mail do Supabase trazem só o link;
// o campo de código fica pronto, recolhido, para quando o modelo passar a enviar {{ .Token }}). O cadastro é barrado no servidor por um hook
// que só aceita e-mails designados pela DRS.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.119.2";
import { SUPABASE_URL, SUPABASE_CHAVE_PUBLICAVEL } from "./config.js";

// Só aprovamos clientes que devolvem para o Claude. Bloqueia cliente registrado por terceiros (phishing).
const RETORNOS_PERMITIDOS = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

const SECOES = ["login", "codigo", "consentimento"];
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

const MSG_NAO_DESIGNADO = "Este e-mail não está designado pela DRS. Fale com o gestor da área.";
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
  const { error } = await supabase.auth.oauth.approveAuthorization(authorizationId);
  if (error) erro("Falha ao autorizar: " + error.message);
};
$("negar").onclick = async () => {
  const { error } = await supabase.auth.oauth.denyAuthorization(authorizationId);
  if (error) erro("Falha ao negar: " + error.message);
};

carregar();
