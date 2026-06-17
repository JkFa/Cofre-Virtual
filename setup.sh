#!/usr/bin/env bash
#
# setup.sh — prepara e executa o Cofre Virtual no Ubuntu 24.04 LTS.
#
# O que faz:
#   1. Instala dependências de sistema (GTK, WebKitGTK, build tools).
#   2. Instala Rust (rustup) se ausente.
#   3. Instala Node.js + a CLI do Tauri 2 se ausentes.
#   4. Roda os testes do núcleo criptográfico.
#   5. (opcional) Inicia o app em modo dev.
#
# Uso:
#   chmod +x setup.sh
#   ./setup.sh            # instala tudo, testa e pergunta se abre o app
#   ./setup.sh --build    # instala, testa e gera os instaladores (.deb/.AppImage/.rpm)
#   ./setup.sh --no-run   # instala e testa, sem abrir o app
#
# NÃO execute como root (use seu usuário normal; o script chama sudo quando precisa).

set -euo pipefail

# ----- cores p/ legibilidade -----
b() { printf "\033[1;33m%s\033[0m\n" "$*"; }      # amarelo (passos)
ok() { printf "\033[1;32m%s\033[0m\n" "$*"; }     # verde
err() { printf "\033[1;31m%s\033[0m\n" "$*" >&2; } # vermelho

MODE="run"   # run | build | no-run
case "${1:-}" in
  --build) MODE="build" ;;
  --no-run) MODE="no-run" ;;
  "" ) ;;
  *) err "Opção desconhecida: $1"; exit 1 ;;
esac

# ----- segurança básica -----
if [[ "${EUID}" -eq 0 ]]; then
  err "Não rode como root. Use seu usuário normal (o script usa sudo quando necessário)."
  exit 1
fi

# Garante que estamos na raiz do projeto (onde existe a pasta src-tauri).
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${SCRIPT_DIR}"
if [[ ! -d "src-tauri" ]]; then
  err "Não encontrei a pasta 'src-tauri'. Rode este script de dentro da pasta do projeto (cofre-virtual)."
  exit 1
fi

# ----- 0. confere versão do Ubuntu (aviso, não bloqueia) -----
if command -v lsb_release >/dev/null 2>&1; then
  VER="$(lsb_release -rs || true)"
  if [[ "${VER}" != "24.04" ]]; then
    b "Aviso: este script foi feito para Ubuntu 24.04; você está em ${VER}. Vou tentar mesmo assim."
  fi
fi

# ----- 1. dependências de sistema -----
b "[1/5] Instalando dependências de sistema (precisa de sudo)..."
sudo apt-get update -y
# No Ubuntu 24.04 o WebKit é a versão 4.1 (não 4.0). Tauri 2 usa a 4.1.
sudo apt-get install -y \
  libwebkit2gtk-4.1-dev \
  libgtk-3-dev \
  librsvg2-dev \
  patchelf \
  build-essential \
  curl wget file \
  libssl-dev \
  libayatana-appindicator3-dev \
  pkg-config
ok "Dependências de sistema prontas."

# ----- 2. Rust -----
if ! command -v cargo >/dev/null 2>&1; then
  b "[2/5] Instalando Rust (rustup)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # Carrega o cargo no shell atual.
  source "${HOME}/.cargo/env"
  ok "Rust instalado."
else
  ok "[2/5] Rust já presente: $(rustc --version)"
fi
# Garante cargo no PATH mesmo se já existia via rustup.
[[ -f "${HOME}/.cargo/env" ]] && source "${HOME}/.cargo/env" || true

# ----- 3. Node.js + CLI do Tauri -----
if ! command -v node >/dev/null 2>&1; then
  b "[3/5] Instalando Node.js..."
  sudo apt-get install -y nodejs npm
  ok "Node.js instalado: $(node --version)"
else
  ok "[3/5] Node.js já presente: $(node --version)"
fi

if ! cargo tauri --version >/dev/null 2>&1; then
  b "    Instalando a CLI do Tauri 2 (compila do zero; pode levar alguns minutos)..."
  cargo install tauri-cli --version "^2" --locked
  ok "CLI do Tauri instalada."
else
  ok "    CLI do Tauri já presente: $(cargo tauri --version)"
fi

# ----- 4. testes do núcleo criptográfico -----
b "[4/5] Compilando e rodando os testes de criptografia..."
pushd src-tauri >/dev/null
if cargo test; then
  ok "Testes passaram — o núcleo criptográfico está íntegro."
else
  err "Os testes falharam. Não prossiga para o uso até resolver isso."
  popd >/dev/null
  exit 1
fi
popd >/dev/null

# ----- 5. rodar ou buildar -----
case "${MODE}" in
  build)
    b "[5/5] Gerando instaladores (.deb / .AppImage / .rpm)..."
    pushd src-tauri >/dev/null
    cargo tauri build
    popd >/dev/null
    ok "Build concluído. Veja: src-tauri/target/release/bundle/"
    ;;
  no-run)
    ok "[5/5] Tudo pronto. Para abrir o app depois:  cd src-tauri && cargo tauri dev"
    ;;
  run)
    b "[5/5] Tudo instalado e testado."
    read -r -p "Abrir o app agora em modo dev? [S/n] " ans
    ans="${ans:-S}"
    if [[ "${ans}" =~ ^[Ss]$ ]]; then
      pushd src-tauri >/dev/null
      cargo tauri dev
      popd >/dev/null
    else
      ok "Ok. Para abrir depois:  cd src-tauri && cargo tauri dev"
    fi
    ;;
esac
