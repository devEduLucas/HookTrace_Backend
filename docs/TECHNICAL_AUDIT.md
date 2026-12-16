# Auditoria técnica — HookTrace Backend

**Repositório:** `devEduLucas/HookTrace_Backend`  
**Base auditada:** `main` em `cde0d7656c0ef541fc3f705696a0ab5439ab9267` (16/12/2026)  
**Stack verificada:** Java 21, Spring Boot 4.2.0, Maven, MySQL 8.4, Flyway.  
**Escopo:** 56 arquivos em `src/main`, 16 classes de teste, quatro migrations, documentação API, workflow CI, wrapper Maven, Docker Compose e exemplos de ambiente.

Legenda: **Bug confirmado** = comportamento incorreto demonstrável; **Risco** = depende de configuração/condições externas; **Melhoria** = evolução não exigida pela implementação atual.

## 1. Regras de negócio faltantes ou inconsistentes

### 1.1 Rate limit de recuperação de senha não serializava a decisão final
- **Severidade:** Alta.
- **Tipo:** Bug confirmado.
- **Localização:** `AuthRateLimiter.java`, métodos `recordPasswordResetRequest` (linha 165) e `consume` (linha 135); `PasswordResetService.java`, método `requestReset` (linha 65).
- **Descrição:** O fluxo de recuperação verificava o limite e incrementava os buckets de conta/IP, mas não repetia a verificação depois do upsert. Requisições concorrentes podiam passar na verificação inicial antes de disputar a atualização no MySQL e todas continuarem para a criação/envio de tokens. Ingestão, replay e cadastro já utilizavam a sequência verificar → incrementar atomicamente → verificar.
- **Impacto:** Sob concorrência, o limite configurado de solicitações de recuperação podia ser ultrapassado, permitindo abuso de envio de e-mails e consumo de recursos.
- **Correção objetiva:** Reutilizar a sequência atômica de `consume` para os buckets de conta e IP, preservando as durações de janela e bloqueio configuradas. Fazer a transação de `requestReset` confirmar o contador quando a exceção 429 for lançada, sem criar token nem enviar e-mail.
- **Aplicada:** **Sim**, integrada à `main` pela PR #11. Incluído teste de integração concorrente com dez requisições simultâneas e limite de três; a execução completa da CI da PR terminou com sucesso.

### 1.2 Query string pode carregar credenciais em texto claro
- **Severidade:** Alta.
- **Tipo:** Risco condicionado ao conteúdo recebido.
- **Localização:** `WebhookIngestionService.java`, linha 109 (captura da query); `WebhookEventRepository.java`, linhas 44 e 166 (persistência/leitura); `WebhookEventService.java`, linha 114 (resposta de detalhe); `ReplayService.java`, método `appendCapturedQuery` (linha 172).
- **Descrição:** A query string original é persistida sem criptografia e devolvida integralmente no endpoint de detalhe. Ela também é anexada ao destino durante Replay. Se um provedor enviar API keys, tokens ou assinaturas na URL, esses valores ficam disponíveis no banco, na API de inspeção e no destino de replay.
- **Impacto:** Exposição de segredos em repouso e para qualquer consumidor autorizado que consulte o evento; cópias desses valores podem ainda ser encaminhadas a um destino de replay.
- **Correção sugerida:** Definir uma política explícita para query parameters sensíveis. Uma solução compatível com fidelidade de replay é armazenar a query original protegida, devolver uma versão mascarada na inspeção e descriptografar somente durante Replay autorizado. A lista de parâmetros a mascarar e a necessidade de replay byte a byte precisam ser definidas pelo produto.
- **Aplicada:** **Não**. Alteraria um contrato documentado e a fidelidade do Replay; depende de decisão do time.

### 1.3 Duplicidade e ordem dos webhooks não têm semântica de domínio definida
- **Severidade:** Média (ponto de confirmação, não bug confirmado).
- **Localização:** `WebhookIngestionService.java`, método `capture`; `WebhookEventRepository.java`, método `save`; `WebhookEventService.java`, consulta paginada ordenada por `received_at DESC, id DESC`.
- **Descrição:** Cada entrega válida cria um novo evento. Não há chave de idempotência/provider event ID, nem campo de timestamp do evento de origem; a consulta ordena pelo recebimento no HookTrace. Isso é coerente com uma ferramenta de tracing que precisa registrar cada tentativa, inclusive redeliveries, mas não permite reconstruir a ordem de ocorrência definida pelo provedor.
- **Impacto:** Se o produto espera deduplicar entregas ou ordenar por horário de origem, o modelo atual não atende esse requisito. Se o objetivo é preservar cada tentativa de entrega, o comportamento é adequado.
- **Correção sugerida:** Confirmar se redeliveries devem ser mantidas como eventos separados e se o produto precisa de um campo opcional de event ID/timestamp do provedor.
- **Aplicada:** **Não**. Não foi inventada uma regra de deduplicação.

## 2. Erros de arquitetura

### 2.1 Validação SSRF não fixa o endereço DNS utilizado na conexão
- **Severidade:** Alta.
- **Tipo:** Risco de segurança condicionado a DNS controlado/alterável.
- **Localização:** `OutboundUrlPolicy.java`, linhas 73–90; `ReplayHttpClient.java`, linhas 60–70 e 105.
- **Descrição:** A política resolve o host e valida os endereços retornados. Depois, o cliente HTTP realiza a conexão usando a URI e pode resolver o hostname novamente. O comentário da própria política reconhece que o DNS pode mudar após a validação.
- **Impacto:** Em cenário de DNS rebinding, um hostname que resolve para IP público durante a validação pode resolver para endereço privado/interno no momento da conexão, abrindo caminho para SSRF. Desabilitar redirects reduz outro vetor, mas não elimina esse.
- **Correção sugerida:** Manter e aplicar regras de egress na infraestrutura de produção; adicionalmente, avaliar resolução/pinning de IP no transporte HTTP, preservando SNI e validação do certificado para o hostname original. Não basta repetir a validação antes de enviar.
- **Aplicada:** **Não**. Exige mudança de transporte ou controles de rede que não podem ser comprovados apenas com a alteração local. A configuração atual documenta a necessidade de egress controls.

### 2.2 Replay síncrono ocupa uma thread durante a chamada externa
- **Severidade:** Média.
- **Tipo:** Risco de capacidade/ disponibilidade.
- **Localização:** `ReplayService.java`, linha 87; `ReplayHttpClient.java`, linha 105; `application.yaml`, linha 57.
- **Descrição:** A chamada ao destino ocorre sincronamente no request thread. O timeout padrão de request é dez segundos.
- **Impacto:** Sob muitos replays simultâneos ou destinos lentos, threads HTTP ficam ocupadas e podem reduzir a disponibilidade das rotas de API.
- **Correção sugerida:** Manter o modelo síncrono para baixo volume, conforme contrato atual. Se a carga exigir, evoluir para execução assíncrona com estado de tentativa consultável; isso mudaria o contrato e não deve ser introduzido sem requisito.
- **Aplicada:** **Não**. Melhoria condicionada a volume/SLO.

### 2.3 Chave de criptografia de headers pode herdar o ciclo de vida do JWT
- **Severidade:** Média.
- **Tipo:** Risco operacional.
- **Localização:** `application.yaml`, linha 47; `SensitiveHeaderEncryptionService.java`, construtor e derivação de chave; `.env.example`, seção `INGESTION_ENCRYPTION_KEY`.
- **Descrição:** `INGESTION_ENCRYPTION_KEY` herda `JWT_SECRET` quando não configurada. A derivação por finalidade separa criptograficamente os usos, mas a rotação do JWT secret também altera a chave derivada usada para descriptografar headers históricos.
- **Impacto:** Rotacionar o JWT secret sem uma chave de ingestão estável pode tornar irrecuperáveis os headers sensíveis já armazenados.
- **Correção sugerida:** Configurar uma `INGESTION_ENCRYPTION_KEY` independente e estável em produção, guardá-la em secret manager e planejar rotação/recriptografia antes de trocar a chave.
- **Aplicada:** **Não**. A aplicação já suporta a variável dedicada e a documentação alerta para essa necessidade; falta garantir a configuração do ambiente de produção.

### 2.4 Credenciais padrão são restritas ao desenvolvimento, não segredos de produção
- **Severidade:** Baixa.
- **Tipo:** Melhoria/configuração.
- **Localização:** `application.yaml`, datasource; `compose.yaml`; `.env.example`.
- **Descrição:** Existem credenciais de MySQL padrão para desenvolvimento. O Compose limita a publicação da porta ao loopback e o exemplo de ambiente avisa para não reutilizá-las em produção. `JWT_SECRET` não possui valor padrão e é validado no startup.
- **Impacto:** Risco somente se a implantação ignorar as variáveis de ambiente e reutilizar os defaults locais.
- **Correção sugerida:** Garantir variáveis próprias no ambiente de produção e bloquear deploy sem segredos fortes.
- **Aplicada:** **Não necessária no código atual**; depende da configuração de deploy.

## 3. Testes

### 3.1 Workflow não alcançou o Maven na execução mais recente
- **Severidade:** Alta para a confiabilidade do CI.
- **Tipo:** Falha de infraestrutura/bootstrap confirmada, não falha de teste.
- **Localização:** `.mvn/wrapper/maven-wrapper.properties`, linha 3; `.github/workflows/backend-ci.yml`, etapa `Build and run tests`.
- **Descrição:** A execução #42, no commit auditado, falhou ao baixar a distribuição Maven do endereço configurado em `repo.maven.apache.org`. O log termina em `wget: Failed to fetch ... apache-maven-3.10.3-bin.zip`; o comando `clean verify` não chegou a executar. Portanto, essa execução não comprova falha de compilação ou de testes.
- **Impacto:** A branch principal ficou sem uma validação automatizada confiável após a integração da PR #10.
- **Correção objetiva:** Usar a distribuição oficial do Maven 3.10.3 no CDN oficial do Apache e repetir o workflow.
- **Aplicada:** **Sim**, integrada à `main` pela PR #11. A CI subsequente terminou com sucesso.

### 3.2 Qualidade e cobertura observadas
- **Severidade:** Baixa (observação).
- **Localização:** 16 classes em `src/test/java`, incluindo `WebhookIngestionTests`, `ReplayCoverageTests`, `ReplayDashboardTests`, `HardeningTests`, `AuthSecurityFeaturesTests`, `FlywayMigrationTests` e `ForwardedIpSecurityTests`.
- **Descrição:** A suíte usa Spring Boot/MockMvc, banco MySQL real no workflow e servidores HTTP locais para testar Replay. Há verificações de persistência, isolamento por proprietário, criptografia de headers, truncamento de resposta, redirects, timeouts, rate limit concorrente de cadastro, rotação de refresh token, migrações e retenção. Os mocks observados isolam principalmente o envio de e-mail; não substituem os repositórios nem a lógica de domínio central.
- **Limitações:** `HooktraceBackendApplicationTests.contextLoads` (linha 10) é apenas um smoke test. Não foram encontrados testes que definam a política de duplicidade/ordem do provedor, a exposição de segredos na query string ou DNS rebinding. Esses casos precisam de requisitos e, depois, testes específicos.
- **Aplicada:** **Sim**, foi adicionado `PasswordResetRateLimitConcurrencyTests` para o bug identificado em 1.1. A suíte completa executou com sucesso na CI da PR #11 (run `49889818531`).

## 4. Endpoints incorretos

**Resultado: nenhum bug confirmado de método HTTP, autenticação, status ou validação foi encontrado nos contratos atuais.**

- `WebhookIngestionController.capture`: aceita métodos HTTP suportados pelo servidor e retorna 202. A rota pública é autenticada pelo token opaco do endpoint, conforme a documentação.
- `WebhookEndpointController.create`: POST retorna 201; leitura/alteração retornam 200; exclusão retorna 204. Rotas exigem JWT e o serviço filtra por proprietário.
- `WebhookEventController`: leitura exige JWT; exclusão retorna 204; acesso a evento de outro usuário retorna 404.
- `ReplayController.replay`: retorna 201 porque cria e persiste uma tentativa, inclusive quando o destino responde 4xx/5xx ou ocorre falha de rede. Isso é intencional e documentado, não um 200 indevido.
- `DashboardController.get`: GET autenticado, com validação do intervalo no serviço.
- `AuthController` e `PasswordResetController`: os códigos 201/200/202/204 e os endpoints públicos/protegidos correspondem aos fluxos documentados.
- `GlobalExceptionHandler`: erros de validação e de domínio não são convertidos em sucesso; falhas inesperadas retornam 500 genérico, sem detalhes internos no corpo. Falhas de autenticação geradas pelo Spring Security seguem o tratamento próprio documentado.

**Observação de contrato:** `DELETE /api/v1/endpoints/{id}/destination` retorna 200 com o endpoint atualizado, em vez de 204. Isso é consistente com `docs/API.md` e não foi alterado.

## Cinco achados de maior prioridade

1. **Alta —** Corrigir o rate limit concorrente de recuperação de senha. **Aplicado**, com teste de integração.
2. **Alta —** Tratar DNS rebinding no caminho de Replay, combinando transporte com egress controls. **Pendente**.
3. **Alta —** Definir proteção para credenciais eventualmente presentes na query string. **Pendente de decisão de produto**.
4. **Alta —** Recuperar a confiabilidade da CI; a falha #42 ocorreu no download do Maven, antes dos testes. **Correção do wrapper aplicada e validada pela CI verde da PR #11.**
5. **Média —** Separar e manter estável a chave de criptografia dos headers ao rotacionar JWT. **Pendente de configuração operacional**.

## Pontos que precisam de confirmação do time

1. Redeliveries do mesmo webhook devem permanecer como eventos separados ou devem ser deduplicadas por identificador do provedor?
2. O produto precisa ordenar eventos pelo timestamp de origem do provedor ou o horário de recebimento no HookTrace é a referência correta?
3. Quais parâmetros de query são considerados segredos? O inspetor deve mascará-los? Replay deve usar o valor original protegido?
4. Replay síncrono é requisito do produto ou existe expectativa de volume que justifique processamento assíncrono?
5. A implantação de produção já define `INGESTION_ENCRYPTION_KEY` independente do JWT secret e controles de egress para o serviço?
6. A recuperação de senha deve ficar indisponível quando `MAIL_ENABLED=false` (configuração atual) ou o deploy deve falhar/alertar explicitamente?

## Limitações da auditoria

- A execução #42 não compilou nem executou testes porque o bootstrap do Maven falhou no download. A falha foi resolvida na PR #11.
- A PR #11 foi integrada à `main` no commit `99fb8343d7f0e82fd9287d20902bf6024488413e`.
- A execução de CI `49889818531` terminou com sucesso, incluindo a etapa `Build and run tests` e o ambiente MySQL 8.4.
