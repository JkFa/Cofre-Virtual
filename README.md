# Cofre Virtual

Aplicativo desktop (Tauri 2 + Rust) para guardar arquivos dentro de um único
container criptografado `.vault`, aberto por senha — opcionalmente com keyfile
como segundo fator. Inclui auto-travamento por inatividade e backup.

Toda a criptografia roda no backend Rust. O frontend (HTML/CSS/JS) é apenas a
interface e nunca recebe a senha, a chave derivada ou os bytes dos arquivos
(exceto no instante de extrair, quando o backend grava direto no disco).

## Como funciona a segurança

- **Derivação de chave:** Argon2id (memória ~64 MiB, 3 iterações), com salt
  aleatório de 16 bytes por cofre.
- **Cifra:** ChaCha20-Poly1305 (AEAD) com nonce aleatório de 12 bytes por
  operação. O cabeçalho em claro entra como AAD, então adulterar salt/params
  invalida a tag.
- **Keyfile (opcional):** o conteúdo do keyfile é resumido (SHA-256) e combinado
  com a senha via HKDF **antes** do Argon2id. Sem o keyfile, o material de
  entrada muda e a chave correta nunca é derivada — é um segundo fator real.
- **Memória:** senha, material do keyfile e chave usam `zeroize` e são limpos ao
  sair de escopo e no auto-travamento.
- **Auto-travamento:** o timer é autoritativo no backend. O frontend só reporta
  atividade; ao expirar, a chave é zerada e a UI volta à tela de bloqueio.
- **Backup:** cópia do container já criptografado, com verificação de hash.
  Backup automático antes de remover arquivos ou trocar credenciais.

## Formato do arquivo `.vault`

```
[0..4)   MAGIC "CVLT"
[4]      versão (1)
[5..7)   reservado
[7..11)  tamanho do cabeçalho claro (u32 LE)
[11..]   cabeçalho claro (JSON): salt, params Argon2id, nonce, keyfile_required
depois   payload ChaCha20-Poly1305: JSON com o índice e os bytes dos arquivos
```

## Pré-requisitos (Linux)

- Rust (stable) e Cargo — instale via https://rustup.rs
- Node.js 18+ (apenas para a CLI do Tauri)
- CLI do Tauri: `cargo install tauri-cli --version "^2"`
- Dependências de sistema (Debian/Ubuntu):

  ```bash
  sudo apt update
  sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev \
    librsvg2-dev patchelf build-essential curl wget file \
    libssl-dev libayatana-appindicator3-dev
  ```

  Fedora:

  ```bash
  sudo dnf install webkit2gtk4.1-devel gtk3-devel librsvg2-devel \
    openssl-devel libappindicator-gtk3-devel patchelf
  ```

## Rodar em desenvolvimento

```bash
cd src-tauri
cargo tauri dev
```

## Gerar o build de produção

```bash
cd src-tauri
cargo tauri build
```

Os instaladores (.deb, .rpm, .AppImage) ficam em
`src-tauri/target/release/bundle/`.

## Testes do núcleo criptográfico

```bash
cd src-tauri
cargo test
```

Os testes cobrem: roundtrip de cifragem, rejeição de senha errada e
obrigatoriedade do keyfile.

## Uso

1. **Criar cofre:** escolha onde salvar, defina a senha (e, se quiser, um
   keyfile — pode gerar um novo). 
2. **Abrir cofre:** selecione o `.vault`, informe a senha (e o keyfile, se
   exigido) e o tempo de inatividade até travar.
3. **Gerenciar:** arraste arquivos para a janela ou use "Adicionar arquivo";
   extraia ou remova quando quiser.
4. **Backup:** "Exportar backup" gera uma cópia verificada do container.
5. **Trocar senha/keyfile:** botão "Senha / keyfile" re-deriva e re-cifra o
   cofre (com backup automático antes).

## Avisos importantes

- **Não há recuperação.** Se você perder a senha ou o keyfile, os dados são
  irrecuperáveis — é esse o objetivo da criptografia.
- Guarde o keyfile **separado** da senha; juntos no mesmo lugar, ele deixa de
  ser um segundo fator.
- Faça backups do `.vault` em local distinto do original.
- Este projeto usa primitivas criptográficas consagradas via crates auditadas,
  mas não passou por auditoria de segurança independente. Avalie isso antes de
  confiar dados críticos a ele.
