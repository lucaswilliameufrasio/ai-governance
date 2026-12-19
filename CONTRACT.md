# Tucano — contrato do primeiro piloto

O catálogo registra agentes, skills, modelos e MCPs por origem, caminho,
SHA resolvido, revisão aprovada e clientes compatíveis. O conector local
verifica o SHA antes de instalar. Primeiro piloto: um agente que consulta
logs fictícios, com leitura (10) e exportação (11) como ações distintas.

1. Emitir uma solicitação com identidade verificada do usuário, agente,
   perfil, domínio, ferramenta, ação e revisão. Cada delegação restringe
   o escopo; permissões dos agentes não são somadas às do usuário.
2. Resolver os IDs com o dicionário da versão publicada pelo
   [Cacique](https://github.com/lucaswilliameufrasio/policy-platform/blob/main/CONTRACT.md).
   Exigir autorização para todos os elos da delegação na mesma versão.
   A persona dev (nó 3) lê, mas não exporta. Após a versão 8 perde a leitura.
3. Só executar se o [Guará](https://github.com/lucaswilliameufrasio/guara-authz)
   responder positivamente na versão esperada e houver reserva financeira
   quando aplicável. Negar em caso de contexto ausente, erro de I/O ou
   versão antiga. Não considerar um recurso governado se puder ser chamado
   diretamente pelo cliente sem passar pelo conector ou gateway.
4. Registrar decisão, revisão, duração, consumo e custo por tarefa concluída.
   Evitar armazenar prompt, argumentos sensíveis ou credenciais.

## Piloto local implementado

```js
const sdk = require('../guara-authz/sdk/guara.cjs');
const check = require('./guara.cjs').authorizer(sdk, '../guara-authz/target/release/guara', 'lab.sqlite');
const result = check(7, [1, 3], 11);
// result.allowed === false, result.checks[1].path = [3, 2]
```

O adaptador usa somente leitura. Quem chama resolve identidades e versão
do dicionário antes da consulta. Erro interrompe a operação; não há
fallback permissivo. O piloto integra a autorização, sem captura de
identidade, UI ou débito financeiro. Para reproduzir com os três checkouts
lado a lado, rode no `guara-authz`: `cargo build --locked --release --bin guara`
e `node sdk/pilot.cjs --integration`.

## Reserva de orçamento implementada

`budget.cjs` (Node 26, `node:sqlite`) guarda limites e reservas em
milionésimos de dólar. Fluxo por chamada: autorizar no Guará, `reserve`
com o custo máximo, executar, `settle` com o custo real ou `release` em
falha. A chave é de idempotência: repetir devolve o mesmo resultado, e
reutilizar a chave com outro valor é erro. Reservas vencidas liberam o
saldo na próxima reserva da conta; um `settle` tardio ainda é cobrado e
volta marcado como `late`. Custo acima do reservado é registrado e
devolvido em `overrun`, não escondido.

Escritores se serializam com `BEGIN IMMEDIATE`, inclusive entre processos
no mesmo host. No teste, oito processos tentaram 400 reservas de 250 µUSD
contra 10.000 µUSD: exatamente 40 foram aceitas (`node --test budget.test.cjs`).
Ainda não há captura de identidade: o chamador informa a conta.

## Chamada governada

`gateway.cjs` encadeia as peças numa única função:

1. `identity.resolve(sessão)` devolve `{account, nodes}` de fonte confiável
   (sessão do IdP ou token já verificado pelo host), nunca do agente.
   `nodes` traz todos os elos da delegação: usuário, agente e subagentes.
2. Todos os elos precisam ser autorizados pelo Guará na versão pedida.
   Negação devolve o elo bloqueado e o caminho da regra; versão antiga
   ou falha de armazenamento lança erro e nada é reservado.
3. Reserva do custo máximo. Saldo insuficiente nega antes de executar.
4. A chamada roda uma vez. Repetir a mesma chave devolve `duplicate` e
   não executa de novo. Falha libera a reserva; custo desconhecido cobra
   o máximo reservado e marca `estimated`.

Duas opções de identidade (`identity.cjs`); o operador escolhe uma:

| Opção | Quando usar | Identidade |
|---|---|---|
| `muira` (padrão) | Várias máquinas, equipe, perfil `ops` | JWT do Muira verificado localmente |
| `localUser` | Um usuário, uma máquina, offline | Conta do sistema operacional do lançador |

`muira({issuer, audience, bindings, agents, requireMfa, maxAgeSeconds})`
verifica um token que o host já obteve: só RS256, `iss`, `aud` igual ao
client id, `exp`, `kid` no JWKS. Chaves que não são RSA (o Muira publica
ML-DSA-44 como `AKP`) são ignoradas, e um `kid` desconhecido força nova
leitura do JWKS no máximo uma vez por minuto. Só access tokens
(`token_use: "access"`) são aceitos: o `id_token` e os tokens de máquina
são recusados. Usuários são ligados por `sub`, nunca por e-mail. Para `ops`,
`requireMfa` exige `mfa` em `amr` e, com `maxAgeSeconds`, um `auth_time`
recente; a falta devolve `mfa_required`, para o host reenviar ao Muira com
`acr_values=mfa&max_age=...`. Falha de rede ao ler o JWKS lança erro.

Nas duas opções, `bindings` liga o usuário a `{account, node}` e `agents`
liga o nome do agente, informado pelo lançador confiável, a um nó do Guará.
Usuário ou agente fora da configuração é negado.

### Login com o Muira

`tucano-auth.cjs` (sobre `login.cjs`) obtém o token numa máquina de
desenvolvimento:

```sh
mkdir -p ~/.config/tucano
echo '{"issuer":"https://auth.lucaswilliameufrasio.com","clientId":"<client id>","redirectUri":"http://127.0.0.1:53682/callback"}' > ~/.config/tucano/muira.json
node tucano-auth.cjs set-secret < arquivo-com-o-segredo   # vai para o cofre, não para o disco
node tucano-auth.cjs login          # --mfa pede segundo fator recente (perfil ops)
node tucano-auth.cjs status         # sub, amr e validade; nunca imprime token
node tucano-auth.cjs token          # access token válido no stdout, para o host
node tucano-auth.cjs logout         # revoga o refresh no Muira e apaga o local
```

- Authorization Code com PKCE `S256`, `state` e `nonce`. O callback em
  loopback só aceita o pedido com o `state` certo; qualquer outro recebe 400
  e é ignorado. O `id_token` precisa ter o `nonce` enviado e `aud` igual ao
  client id.
- O Muira não tem client público e confere o `redirect_uri` exato, porta
  incluída. Por isso o client do Tucano é confidencial, a porta é fixa e o
  segredo fica no cofre do sistema (Secret Service, via `secret-tool`), assim
  como a sessão. O valor entra pelo stdin e nunca aparece na lista de processos.
- Sem Secret Service disponível, `"store": "file"` no `muira.json` guarda
  segredo e sessão em `~/.local/state/tucano/<serviço>.secrets.json`, com
  permissão 0600 e gravação atômica. É mais fraco que o cofre: qualquer
  processo do usuário e os backups da home conseguem ler esse arquivo. Só é
  usado quando pedido. Nesta máquina, o KWallet 6 está rodando, mas a API de
  Secret Service dele está desligada (`org.freedesktop.secrets` não responde).
  `keyringService` separa perfis, por exemplo, testes da sessão real.
- O refresh roda dentro de uma trava entre processos, e a sessão é relida
  depois de pegar a trava. Assim, dois processos nunca reutilizam o mesmo
  refresh token, o que faria o Muira revogar a família inteira. Se a resposta
  for `invalid_grant`, a sessão local é apagada e o comando sai com código 3
  (`login_required`). Se o Muira estiver fora do ar, a sessão é mantida.

Testes:

- `node --test login.test.cjs`: Muira falso com PKCE, rotação e revogação
  da família.
- `experiments/muira-local.sh up` e depois `node experiments/muira-e2e.cjs`:
  Muira real e descartável em Docker, com chaves aleatórias e rede própria.
  O teste faz o setup do primeiro admin, registra o client, faz o login PKCE,
  roda uma chamada governada pelo Guará, recusa o `id_token` como bearer,
  rotaciona o refresh e confirma que reutilizar o refresh antigo revoga a
  família. Não está no CI, porque a imagem do Muira vem de um repositório
  privado.
- `node experiments/muira-harness-setup.cjs <pasta> <serviço> [keyring|file]`
  prepara um teste de harness com identidade do Muira: admin, client,
  consentimento, login gravado e `muira.json`.

Outros testes: `node --test gateway.test.cjs identity.test.cjs` (autorizador
e Muira falsos, JWKS com AKP antes da RSA) e, no Guará, `node sdk/governed.cjs`
(binário real, três checkouts lado a lado).

## API local e hooks dos harnesses

`tucano-serve.cjs` sobe a API local (`server.cjs`) a partir de
`~/.config/tucano/server.json`: identidade (`muira` ou `local`), ligações de
usuários e agentes, binário e banco do Guará, banco e limites do orçamento.
Os limites do arquivo valem como fonte da verdade e são regravados a cada início.

- **Transporte:** socket Unix com permissão 0600, num diretório 0700 em
  `$XDG_RUNTIME_DIR/tucano/`. Não abre porta TCP, então páginas no navegador e
  outros usuários da máquina não alcançam a API. O servidor recusa um diretório
  com permissão mais aberta e um segundo servidor no mesmo socket.
- **Rotas:** `GET /v1/health`, `POST /v1/authorize` (só autorização),
  `POST /v1/holds`, `/v1/holds/settle` e `/v1/holds/release`. O token do Muira
  vai em `Authorization: Bearer`.
- **Versão da política:** o servidor lê a versão vigente no Guará (operação
  `head`). Se o Cacique publicar no meio de uma decisão, repete uma vez. Uma
  revogação vale na consulta seguinte, sem reiniciar.
- **Reservas:** as chaves são separadas por conta. Um usuário não cobra, não
  libera e nem descobre a reserva de outro.
- **Falhas:** qualquer erro do Guará ou do orçamento responde 503, sem detalhes.
  Requisição malformada recebe 400, 413 ou 415.

Limite de confiança: qualquer processo do mesmo usuário alcança o socket. O
nome do agente é um rótulo da configuração do lançador, não uma prova. O que é
autenticado é o usuário (ou a conta do Muira).

### Hooks

`hooks/decide.cjs` mapeia ferramenta → capacidade do Guará
(`~/.config/tucano/hook.json`) e consulta `/v1/authorize`. A resposta só pode
ser **negar** ou **não se opor**: o Tucano nunca libera algo que o harness
perguntaria ao usuário. `unmapped` e `onError` escolhem entre negar (padrão) e
deixar passar.

| Harness | Integração | Nomes das ferramentas |
|---|---|---|
| Claude Code | `hooks/claude-code.cjs` como hook `PreToolUse` | `Bash`, `Write`, `Edit`, `Read`, `mcp__*` |
| OpenCode V2 | plugin `hooks/opencode` (hook de permissão `evaluate`; `tool.execute.before` no V1) | `shell`, `edit`, `read`, ... |
| Grok 2.0.25 | o mesmo `hooks/claude-code.cjs`, num arquivo em `.grok/hooks/` ou `~/.grok/hooks/` | `run_terminal_command`, ... |

No OpenCode, o plugin roda no serviço compartilhado. Por isso o caminho do
`hook.json` vai nas opções do plugin, não numa variável de ambiente:

```jsonc
{"plugins": [{"package": "/caminho/ai-governance/hooks/opencode",
              "options": {"config": "/caminho/hook.json"}}]}
```

O Grok aceita hooks no formato do Claude Code e respeita
`permissionDecision: "deny"` mesmo com `--permission-mode bypassPermissions`.
Ele também carrega os hooks do `~/.claude/settings.json`. Atenção: o Grok só
roda hooks em pastas marcadas como confiáveis. Numa pasta não confiável, o
Tucano não é consultado.

Para usar a identidade do Muira dentro do harness, `"muira"` no `hook.json`
pode ser o caminho do `muira.json`, porque o processo do harness não herda o
ambiente do shell.

Provas em harness real (19/12/2026), com Guará real e identidade local:

- **OpenCode 2.6.4** com `--auto`: o `shell` foi negado com o motivo da
  política. Depois que a política tirou a proibição, na v2 e sem reiniciar, o
  mesmo comando rodou.
- **Claude Code 2.1.353** com `--allowedTools Bash`: o hook `PreToolUse` negou
  o `Bash` com o mesmo motivo.

- **Grok 2.0.25** com `--permission-mode bypassPermissions` e **identidade
  pelo Muira** (instância descartável, login PKCE de verdade): o comando foi
  bloqueado pela política. Com a política liberada na v2, ele rodou. Depois de
  `tucano-auth logout`, que revoga a sessão no Muira, o hook negou com "faça
  login com `tucano-auth login`". Para o teste, a pasta temporária foi marcada
  como confiável no Grok, com a sua autorização, e a entrada foi removida ao final.

No primeiro teste, o OpenCode deixou passar porque a configuração usava
`bash`. No V2 a ação se chama `shell`.

Testes automáticos: `node --test server.test.cjs` (socket, permissões,
isolamento entre contas, falha fechada e o script do hook do Claude Code) e,
no Guará, `node sdk/governed.cjs` (API com o binário real e revogação na v9).

## Configuração por instalação

| Opção | Quando escolher | Após reiniciar |
|---|---|---|
| Memória | Catálogo pequeno ou sessão efêmera | Recarregar snapshot aprovado |
| Híbrido | Máquina compartilhada, cache ajustável em KiB | Reabrir banco e validar versão |
| Disco | RAM escassa, aceita mais I/O | Reabrir banco e validar versão |
| Adaptativo | Carga variável, com piso e teto de cache por conexão | Reabrir no piso e validar versão |

No adaptativo, definir o orçamento por conexão, a reserva de memória, a meta
de p95 e as faltas de páginas toleradas por mil decisões. Mostrar o alvo
atual, ajustes e folga observada. A falta no cache do SQLite não implica
uma operação faturada pelo provedor. O controle local não altera a política
publicada ou seu hash, nem serve de autorização para exceder o orçamento.

Para cada conexão adaptativa, o operador pode fornecer `CacheBudget` do
Guará: meta horária, preço por GiB-h e preço efetivo por milhão de faltas,
em milionésimos de dólar. Separar o teto de RAM (`ceiling_kib`) da projeção
total (`ram_microusd_hour` + `reads_microusd_hour`). `over_budget` é um
alerta, sem efeito sobre autorizações ou reservas de inferência. Não somar
projeções consecutivas como se fossem despesas realizadas. Exibir valores
ausentes como não configurados. Registrar `last_action` para distinguir
pressão de memória, ociosidade, latência, faltas e limite financeiro.

O operador escolhe o perfil, não o agente. Exibir tamanho real do banco,
RSS, latência p95/p99 e tempo de publicação. Cache de páginas não é limite
de RAM do processo. Comparar custo de memória, armazenamento e IOPS antes
de recomendar um modo. Para trocar, preparar o destino, validar equivalência
e só então redirecionar as leituras. Não há migração automática nesta etapa.

Design system reservado ao Neon após escolha visual. Piloto e painel são
especificações; as implementações de armazenamento ficam no Guará.
