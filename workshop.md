# Prompt para Claude Code — sandbox AWS do workshop

> Escrito para o workshop de 15/12/2026. Conferido em 16/12/2026 contra o
> README do repositório da AWS na revisão `ebc6b555` (licença MIT-0).
> Desde então o motor de produção passou a ser o
> [Guará](https://github.com/lucaswilliameufrasio/guara-authz); o laboratório
> citado no item 3 continua válido para os benchmarks em memória.

Execute uma demonstração funcional na conta temporária do workshop da Valcann.
O painel confirmado é https://github.com/aws-samples/sample-agentic-ai-control-plane.
Use esse repositório como base, fixado na revisão
`ebc6b55598614d2f1fee045ba8e132f884fdc860` ou numa mais nova registrada. Crie três experimentos isolados sobre uma
única instalação. Priorize a demonstração no painel. Vá além do planejamento:
provisione, configure e valide dentro das permissões da sandbox.

## 1. Delimite o ambiente (até 15 minutos)

- Obtenha do portal do workshop a conta esperada, região e horário de expiração.
  Se faltarem, peça esses dados, nunca as credenciais. Use a sessão temporária
  já configurada. Confira `aws sts get-caller-identity` e a região efetiva antes
  de escrever. Pare se a conta ou a região divergir. Não use perfis alternativos.
- Confira instruções do evento, recursos pré-criados, orçamento e permissões.
  Use só dados fictícios. Não conecte sistemas da empresa ou contas pessoais.
  Registre os IDs dos recursos que criar e use um prefixo exclusivo onde possível.
- Leia o README e o código da revisão escolhida. Registre o SHA. Verifique se já
  existem painel, stacks `Platform-*`, Gateway, Cognito, Runtime ou pipeline.
  Se houver instalação compartilhada, use apenas o espaço atribuído à equipe.
  Não sobrescreva recursos do evento nem duplique infraestrutura.

## 2. Disponibilize o painel

Se já houver URL e usuário do workshop, teste o login e siga para os experimentos.
Se a conta for dedicada e o deploy permitido, verifique Node 20+, pnpm 10, CDK v2,
bootstrap, CodeCommit, CodeBuild, CodePipeline, AgentCore, Bedrock e acesso ao
modelo na região. Confira o CDK sintetizado, nomes fixos, permissões e custo
estimado de VPC/NAT, ALB, RDS, ECS e CloudFront antes de provisionar.

Siga a revisão oficial: Cognito sem Entra, CodeCommit exclusivo na sandbox,
branch main, geração do Prisma e deploy de `AgenticAiPlatformPipelineStack`.
Use `-c repoName=...` se mudar o nome do repositório. Ao chegar em
`ApproveDeployment`, envie o link para eu aprovar manualmente. Enquanto isso,
prepare os casos de teste. Não envie código ou resultados ao GitHub.

Obtenha a URL do CloudFront e os IDs necessários pelos outputs. Configure
o primeiro usuário do laboratório se necessário, com senha definida por mim
fora do chat. Só o administrador do laboratório pode gerir personas via
`PlatformAdmins`. Não conceda esse grupo às personas de teste.

Se faltar tempo, permissão ou serviço, registre o bloqueio e execute o subconjunto
permitido. Prefira Gateway e Lambda com dados sintéticos quando disponíveis;
se não houver backend, rode os testes locais no ambiente do workshop. O modo
local do painel oficial depende de serviços AWS já implantados.

## 3. Monte e teste os três projetos

Os repositórios abaixo são PoCs e referências, não três stacks CDK prontas.
Use nomes de agentes e artefatos para separar os experimentos se a interface
não tiver uma entidade “projeto”. Não crie três cópias da plataforma.

1. **Governança de IA** — https://github.com/lucaswilliameufrasio/ai-governance
   Crie agentes `lab-calculadora` e `lab-despesas`, associe as ferramentas de
   exemplo e configure personas `dev` e `ops`. Teste no playground. Identifique
   os modelos disponíveis e se o painel impõe uma lista permitida ou apenas
   seleciona o modelo. Teste uma restrição no escopo do laboratório se suportada.
   Meça tokens, latência e custo por tarefa quando observáveis. Não pressuponha
   LiteLLM nem catálogo Git de skills nativo. Registre como extensão o que faltar.
2. **Plataforma de políticas** — https://github.com/lucaswilliameufrasio/policy-platform
   Inspecione os nomes e esquemas reais das ferramentas. Configure Cedar para
   permitir cálculo a ambos, restringir consulta de despesas ao próprio usuário
   e reservar uma operação disponível a `ops`. Se necessário, use uma ferramenta
   fictícia isolada. Execute a mesma chamada com ambas as personas. Verifique
   a identidade do JWT no interceptor e onde a decisão ocorre: Gateway, AVP ou
   Lambda. Recusa textual do modelo não prova bloqueio. Revogue uma permissão,
   repita e meça a propagação. Execute `experiments/cedar/parity.cjs` após
   `npm ci --ignore-scripts` no diretório do experimento para comparar com a
   referência local, separando essas evidências das chamadas AWS.
3. **Motor hierárquico** — https://github.com/lucaswilliameufrasio/authz-graph-poc
   No ambiente de desenvolvimento da sandbox com Rust compatível, rode
   `cargo test --release --locked --all-targets --all-features` e, se houver
   capacidade, `cargo run --release --locked --example snapshots`.
   Compare decisões de herança, proibição e revogação com Cedar apenas para
   regras equivalentes. O motor experimental roda em paralelo para comparação;
   não substitua a autorização da AWS. Diferencie tempo de preparo, consulta
   e atualização. Não compare nanosegundos em memória com latência de rede.

## 4. Entrega e encerramento

Quando o painel abrir, passe a URL e um roteiro de cliques para acompanhar a
demo. Entregue uma matriz persona × agente × ação × decisão esperada/observada
com evidência sem tokens, custos medidos versus estimados, bloqueios e lacunas.
Guarde localmente código, políticas, comandos e resultados sanitizados antes
da expiração. Não exporte credenciais nem conteúdo privado.

Reserve pelo menos 30 minutos para encerramento, ou mais conforme o evento.
Confirme comigo o fim da demo antes de desmontar. Remova apenas o que esta
execução criou, pelos IDs registrados. Não use os loops de exclusão globais
do README. Remova targets antes do Gateway, políticas antes dos engines,
depois stacks próprias na ordem inversa das dependências. Preserve recursos
compartilhados e `CDKToolkit`. Registre resíduos, inclusive ENIs que podem
persistir por até oito horas, e comunique pendências ao responsável do workshop.
