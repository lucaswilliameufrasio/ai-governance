# Tucano — governança de IA

[Primeiro piloto e perfis de armazenamento do Guará](CONTRACT.md)

Catálogo local para agentes, skills, servidores MCP, ferramentas, modelos
e provedores. A primeira decisão é se a coordenação entre clientes compensa
o custo de manter um serviço. Este repositório registra hipóteses e simulações;
não há painel ou integração implantada.

## Escopo e alternativas

1. **Pessoal:** conector local, SQLite, cofre do sistema e Git opcional.
   Inventariar metadados sem capturar conversas ou credenciais. Distinguir
   instalado, habilitado e efetivamente usado. Medir contexto, latência de
   inicialização e consumo antes/depois do carregamento sob demanda.
2. **Self-hosted:** coordenar vários dispositivos, auditoria, versões e
   automações permanentes. Separar distribuição de configuração e execução.
3. **Gerenciado:** equipes, isolamento, SSO, orçamento e revogação central.
   Só há controle efetivo sobre chamadas que atravessam um ponto de aplicação.
   Um cliente offline não garante revogação imediata; ações críticas exigem
   versão atual ou falham fechadas.

Catálogo Git: URL, caminho, tag e SHA resolvido, responsável, dependências,
clientes compatíveis e versão aprovada. Revisar mudanças de capacidade antes
de atualizar. Testar rollback e detecção de divergência. Comparar Claude Code,
Grok, OpenCode, Codex e Kiro por cliente, sem presumir que uma assinatura
possa ser redirecionada a um proxy. Perfis dev/ops, identidade do usuário,
agente, delegações temporárias e ambiente limitam a autoridade por interseção.

`policy-platform` planeja e verifica regras; `authz-graph-poc` investiga
herança e proibições. A aplicação guarda a versão, resultado, justificativa,
custo e latência, evitando registrar conteúdo. Gateway de inferência opcional.

## Experimento financeiro e de revogação — 15/12/2026

Trecho independente de `policy-platform/experiments/cedar/local.cjs`.
Reproduzir com Node 26.13.1:

```sh
node experiments/budget-cache.cjs | diff -u experiments/budget-cache.log -
```

Saldo de US$ 100, requisições de US$ 2,50. Todas leem o saldo antes dos
débitos na variante ingênua. Valores do log em centavos.

| Rajada | Débito ingênuo (US$) | Reserva serializada (US$) |
|---:|---:|---:|
|1|2,50|2,50|
|10|25|25|
|100|250|100|
|1.000|2.500|100|
|10.000|25.000|100|

É um intercalamento sintético, não um teste de banco. Reservar o máximo,
liquidar o real e liberar o excedente com idempotência; testar timeout,
subagentes e reconciliação. Comparar custo por tarefa concluída incluindo
assinaturas, API incremental, ociosidade, manutenção e qualidade.

Cache: 100 chamadas/s, revogação em 100 ms. TTL de 1, 5, 60 e 300 s deixou
90, 490, 5.990 e 29.990 decisões obsoletas possíveis. Preferir cache de
políticas versionadas a cache de permissões finais. Medir propagação real.

## Referências do workshop e próximos experimentos

- [LiteLLM](https://github.com/BerriAI/litellm): painel de modelos e custos.
- [Enterprise Agentic AI Platform](https://github.com/aws-samples/sample-agentic-ai-platform-demo):
  catálogo, criação de agentes e escopo por projeto.
- [AI Agent Factory](https://github.com/aws-samples/sample-ai-agent-factory):
  registro, gateway e workshop. [RBAC](https://github.com/aws-samples/sample-mcp-gateway-rbac-with-bedrock-agentcore):
  testar duas ferramentas e negação por perfil com Cedar.
- [Agent Platform](https://github.com/aws-samples/sample-agent-platform-with-agentcore)
  e [MCP at Scale](https://github.com/aws-samples/sample-deploy-mcp-servers-at-scale-on-aws):
  comparar portal e hospedagem com [Portals](https://blog.cloudflare.com/zero-trust-mcp-server-portals/)
  e [Code Mode](https://blog.cloudflare.com/code-mode-mcp/) para redução de contexto.

O painel mostrado pela Valcann foi identificado:
[Agentic AI Control Plane](https://github.com/aws-samples/sample-agentic-ai-control-plane).
Use o [prompt para o Claude Code na sandbox](workshop.md) para implantar ou
reaproveitar a plataforma e testar os três projetos. LiteLLM é uma referência
separada. Não há dados de custo real de nuvem nesta rodada.

Após aprovação da definição, Neon responde pelo design system completo com
referências e escolha visual do usuário. Divisão proposta: Grok (pesquisa),
Claude Code (governança), OpenCode (backend), Codex (adaptadores) e modelos
econômicos (validação). Contratos e escopo devem preceder a distribuição.
