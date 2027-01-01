# Caderno de Segurança

Este é um dos cadernos de estudo da [Trilha dos cadernos](https://flaviolovatti.github.io/), que diz por onde começar e onde um continua o outro.

Quem é, o que pode e de onde veio, em três níveis: identidade do usuário, identidade e permissão entre serviços, e proteger o sistema, em Java puro e sem dependências. Cada exemplo tem:

- uma **demo executável** (`XxxDemo.java`) que roda as alternativas lado a lado e **falha** se qualquer afirmação dela deixar de valer;
- uma **página em `docs/`** com simulador interativo, diagramas, limites da técnica, técnicas vizinhas e perguntas de entrevista.

As páginas trazem cópias dos trechos marcados com `// <region>` nos arquivos Java, e o `scripts/check_docs.py` confere que as cópias continuam iguais ao código. Não há JUnit: a própria demo é o teste.

## Os três níveis

Estude na ordem: cada nível usa o que o anterior construiu. O [índice](https://flaviolovatti.github.io/seguranca/) mostra o que você domina ao fim de cada nível e guarda, no seu navegador, quais exemplos você já estudou.

1. **A identidade do usuário**: do login ao token que cada requisição carrega: provar posse do code, girar o refresh token, conferir a assinatura com a chave publicada e escolher entre sessão e JWT.
2. **Identidade e permissão entre serviços**: dentro da rede ninguém é confiável por estar lá: cada conexão prova o workload, e cada operação pergunta se aquele sujeito pode mexer naquele objeto.
3. **Proteger o sistema**: os dados em repouso, as falhas que a autenticação não pega e o artefato que vai para produção.

Antes deste caderno, ajuda o [API gateway](https://flaviolovatti.github.io/apis/nivel-3/08-api-gateway.html), a borda onde a autenticação costuma ser conferida. Depois dele, vêm os [guardrails](https://flaviolovatti.github.io/engenharia-de-ia/nivel-2/07-guardrails.html), com um agente no lugar do usuário, e a [gestão de consentimento](https://flaviolovatti.github.io/pagamentos-e-bancos/nivel-2/06-consent.html) do Open Finance.

## Como rodar

Requer JDK 25 ou mais recente. Não é preciso instalar o Maven: o wrapper (`./mvnw`) baixa a versão certa na primeira execução.

```bash
./mvnw -q compile exec:java                         # lista os exemplos
./mvnw -q compile exec:java -Dexec.args=3           # roda pelo número
./mvnw -q compile exec:java -Dexec.args=pkce        # ou pelo id
```

Ou gere o jar uma vez e rode direto:

```bash
./mvnw -q package
java -jar target/seguranca-1.0-SNAPSHOT.jar supplychain
```

Na IDE, abra a pasta como projeto Maven (pelo `pom.xml`) e rode o `main` de qualquer `XxxDemo`. A saída das demos é em UTF-8; se os acentos saírem quebrados no terminal, rode com `-Dstdout.encoding=UTF-8`.

## Conferindo as páginas

As páginas são HTML estático, e os trechos de código e as saídas que elas mostram são cópias. Um script confere que elas continuam em dia com o código e entre si (Launcher, navegação, índice, README, links, regiões de código e saídas das demos):

```bash
python3 scripts/check_docs.py              # conferências estáticas
python3 scripts/check_docs.py --run        # também compila e compara as saídas mostradas com as das demos
python3 scripts/check_docs.py --siblings   # também os links para os outros cadernos, clonados ao lado
scripts/run_all.sh                         # roda todas as demos e falha se alguma der erro
```

O GitHub Actions (`.github/workflows/check.yml`) roda, a cada push, o `run_all.sh` e o `check_docs.py --run`. O `--siblings` precisa dos outros cadernos clonados ao lado e fica para rodar localmente.

## Exemplos

| # | Exemplo | Nível | Cenário | Código | Página |
|---|---|---|---|---|---|
| 01 | OAuth 2.1 com PKCE | 1 · Identidade | Um code de autorização interceptado no redirect que não troca por token sem o verifier | `pkce` | [página](docs/nivel-1/01-oauth-pkce.html) |
| 02 | OIDC e ciclo de vida de tokens | 1 · Identidade | Refresh token que gira a cada uso, reuso que revoga a família, claims do ID token e DPoP | `tokens` | [página](docs/nivel-1/02-oidc-tokens.html) |
| 03 | JWT assimétrico com JWKS | 1 · Identidade | Um verificador que obedece o `alg` do token aceita `alg=none` e HS256 assinado com a chave pública; o que fixa ES256 e busca a chave pelo `kid` recusa os dois, com cache, rotação em fases e o JWKS fora do ar | `jwks` | [página](docs/nivel-1/03-jwt-jwks.html) |
| 04 | Autenticação: sessão × JWT | 1 · Identidade | Login com sessão no servidor × token assinado | `auth` | [página](docs/nivel-1/04-session-vs-jwt.html) |
| 05 | mTLS e zero trust | 2 · Entre serviços | Um pod comprometido na rede interna: identidade por SPIFFE ID, handshake TLS 1.3 real com certificado de cliente e permissão por operação | `mtls` | [página](docs/nivel-2/05-mtls-zero-trust.html) |
| 06 | Autorização: RBAC × ABAC × ReBAC (Zanzibar) | 2 · Entre serviços | Permissões por papel, atributo e relação, no estilo Zanzibar | `authorization` | [página](docs/nivel-2/06-authorization-zanzibar.html) |
| 07 | Segredos e chaves: envelope encryption | 3 · Proteger | Uma DEK por registro e a KEK girada com rewrap, sem reprocessar os dados | `envelope` | [página](docs/nivel-3/07-envelope-encryption.html) |
| 08 | STRIDE e OWASP API Top 10 | 3 · Proteger | Um usuário logado que enumera IDs e lê pedidos de outros (BOLA), e a correção por objeto; depois API3 (campos), API5 (função) e API7 (SSRF), com o mapa dos dez riscos | `bola` | [página](docs/nivel-3/08-stride-owasp-api.html) |
| 09 | Cadeia de suprimentos: SBOM e SLSA | 3 · Proteger | Um artefato conferido por digest, proveniência e SBOM contra o lockfile antes do deploy | `supplychain` | [página](docs/nivel-3/09-supply-chain.html) |

O código de cada exemplo fica em `src/main/java/seguranca/<pacote>`.

## Limites deliberados

Este caderno ensina a mecânica, não o sistema pronto. Ficam de fora, de propósito:

- **Assinatura do ID token e da prova DPoP**: no 02, as claims e o anti-replay são verificados e a assinatura fica de fora. A assinatura de um JWT (ES256, com a chave pública vinda do JWKS) é o 03.
- **JWKS**: o endpoint e o CDN na frente dele são simulados, com relógio da demo; não há HTTP nem `Cache-Control`. O JSON é um parser mínimo, suficiente para cabeçalho, claims e JWKS.
- **mTLS**: o handshake roda de verdade, só em loopback e com PKI de laboratório emitida pelo `keytool`. Emissão automática, rotação e revogação ficam de fora.
- **Assinatura do atestado de proveniência**: o gate confere o conteúdo do atestado, não a sua autenticidade.
- **KEKs em memória**: em produção, a KEK fica num KMS ou HSM, com política de acesso e auditoria.

Didático, não para produção: use as ideias, não o código, como base de um sistema real.

## Origem

Os nove exemplos vieram de dois cadernos, na reorganização por tema: sete do security-learning (antes 01, 02, 07, 03, 04, 05 e 06) e dois do system-design-learning (antes 67 e 94).
