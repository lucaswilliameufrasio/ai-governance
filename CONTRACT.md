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

O provedor de identidade ainda não foi escolhido: o resolvedor é injetado.
Testes: `node --test gateway.test.cjs` (autorizador falso) e, no Guará,
`node sdk/governed.cjs` (binário real, três checkouts lado a lado).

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
