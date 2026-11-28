// Tela de consentimento OAuth do Supabase Auth para o conector MCP do Claude.
// Valores publicos (URL do projeto e chave publicavel) ficam em config.js. Nenhum segredo aqui.
import { createClient } from "https://esm.sh/@supabase/supabase-js@2.119.2";
import { SUPABASE_URL, SUPABASE_CHAVE_PUBLICAVEL } from "./config.js";

// So aprovamos clientes que devolvem para o Claude. Bloqueia cliente registrado por terceiros (phishing).
const RETORNOS_PERMITIDOS = [
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
];

const $ = (id) => document.getElementById(id);
const mostrar = (id) => { for (const s of ["login", "consentimento"]) $(s).classList.toggle("oculto", s !== id); };
const erro = (msg) => { $("erro").textContent = msg || ""; };

const supabase = createClient(SUPABASE_URL, SUPABASE_CHAVE_PUBLICAVEL, {
  auth: { persistSession: true, detectSessionInUrl: true, flowType: "pkce" },
});

const params = new URLSearchParams(location.search);
const authorizationId = params.get("authorization_id");

async function carregar() {
  erro();
  if (!authorizationId || !/^[A-Za-z0-9_-]{8,200}$/.test(authorizationId)) {
    erro("Pedido de autorizacao invalido. Volte ao Claude e conecte o conector de novo.");
    return;
  }
  const { data: s } = await supabase.auth.getSession();
  if (!s.session) { mostrar("login"); return; }

  const { data, error } = await supabase.auth.oauth.getAuthorizationDetails(authorizationId);
  if (error) { erro("Nao foi possivel ler o pedido: " + error.message); mostrar("login"); return; }
  if (data.redirect_url) { location.assign(data.redirect_url); return; }   // ja autorizado antes

  const retorno = String(data.redirect_uri || "");
  if (!RETORNOS_PERMITIDOS.some((r) => retorno.startsWith(r))) {
    await supabase.auth.oauth.denyAuthorization(authorizationId, { skipBrowserRedirect: true });
    erro("Cliente nao autorizado pela DRS (" + retorno + "). Pedido negado automaticamente.");
    return;
  }
  $("cliente").textContent = data.client?.name || data.client?.client_name || "Claude";
  $("usuario").textContent = data.user?.email || "";
  $("retorno").textContent = retorno;
  mostrar("consentimento");
}

$("entrar").onclick = async () => {
  erro();
  const { error } = await supabase.auth.signInWithPassword({ email: $("email").value.trim(), password: $("senha").value });
  if (error) { erro("Login recusado. Confira e-mail e senha."); return; }
  carregar();
};

$("link").onclick = async () => {
  erro();
  const { error } = await supabase.auth.signInWithOtp({
    email: $("email").value.trim(),
    options: { shouldCreateUser: false, emailRedirectTo: location.href },   // cadastro aberto proibido
  });
  if (error) { erro("Nao foi possivel enviar o link. Usuario designado?"); return; }
  erro(""); $("erro").innerHTML = '<span class="ok">Link enviado. Abra-o neste mesmo navegador.</span>';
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
