# Auditoria técnica — HookTrace Backend

**Repositório:** `devEduLucas/HookTrace_Backend`  
**Base de referência:** `main` em `b2f3e3b2324eadf21bf54eb74c447c20b6365d0d` (16/12/2026).  
**Branch desta rodada:** `fix/close-backend-audit-gaps`.  
**Stack:** Java 21, Spring Boot 4.2.0, Maven, MySQL 8.4 e Flyway.

> Esta auditoria descreve a base integrada e as correções preparadas nesta branch. As alterações desta branch ainda precisam passar pela CI da PR e ser revisadas; não foram aplicadas diretamente em `main`.

## 1. Situação da base integrada

As PRs de implementação #17, #18, #19, #20 e #21 foram integradas à `main`. A validação combinada da base integrada foi concluída:

- [Backend CI — execução 49925752949](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49925752949): **87 testes**, zero falhas, zero erros e zero ignorados; Java 21 e MySQL 8.4.13; `clean verify` concluído com sucesso.
- [OSV scheduled scan — execução 49925753536](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49925753536): concluído com sucesso.
- O artefato `backend-quality-reports` da execução de CI contém JaCoCo e SBOM CycloneDX. A cobertura observada na base foi de aproximadamente **91% de instruções e 65% de branches**.

O resultado acima pertence à `main` antes das alterações desta branch. A nova execução combinada deverá ser conferida na PR antes do merge.

## 2. Correções desta rodada

### 2.1 Histórico global de eventos

A API passa a disponibilizar:

`GET /api/v1/events?page=0&size=25`

Filtros opcionais: `endpointId`, `httpMethod`, `from` e `to`. A resposta paginada inclui `endpointId` e `endpointName`, além do método, tipo, tamanho e data de recebimento. Os resultados são sempre filtrados pelo proprietário autenticado. Um `endpointId` de outro usuário retorna 404.

A rota anterior `GET /api/v1/endpoints/{id}/events` continua disponível e compatível. A consulta global usa a mesma validação de paginação, período máximo de 90 dias e normalização de método.

Teste de regressão adicionado para múltiplos endpoints, ordenação, paginação, filtro por endpoint/método e isolamento entre usuários.

### 2.2 Proteção efetiva do Actuator

A antiga variável `MANAGEMENT_METRICS_OPERATOR_ONLY=true` foi removida como mecanismo de segurança: ela apenas declarava uma intenção e não autenticava ninguém.

A branch introduz uma cadeia de segurança exclusiva para `/actuator/**`:

- `/actuator/health/**` e `/actuator/info` permanecem públicos; os outros endpoints não públicos são negados.
- `/actuator/metrics` exige HTTP Basic com uma conta dedicada de operador, com role `OPERATOR`.
- As credenciais vêm de `MANAGEMENT_METRICS_OPERATOR_USERNAME` e `MANAGEMENT_METRICS_OPERATOR_PASSWORD`; a senha de produção deve possuir entre 32 e 72 bytes UTF-8 (limite do BCrypt).
- O usuário de métricas é separado das contas da aplicação e do JWT de usuário. JWT comum não concede acesso às métricas.
- Os demais endpoints Actuator são negados, inclusive quando a exposição é configurada com wildcard.
- Sem credenciais configuradas, a aplicação cria credenciais aleatórias apenas em memória, não divulgadas em logs; portanto, habilitar métricas por engano não cria uma conta padrão conhecida.
- Quando métricas ou wildcard forem expostos, o validador de produção exige as credenciais dedicadas.

Foram adicionados testes para acesso anônimo, JWT comum, credencial incorreta, operador válido e bloqueio de outros endpoints Actuator. A proteção de aplicação deve ser complementada por TLS e restrição de ingress/rede.

### 2.3 Histórico de falhas na preparação do Replay

Antes desta alteração, a tentativa só era persistida depois da preparação da URL, descriptografia da query e dos headers. Erros nessas etapas desapareciam do histórico.

Agora, após o evento ser localizado e a solicitação passar pelo rate limit, o Replay registra uma tentativa mesmo quando a preparação falha. O resultado é `successful=false`, `responseStatus=null` e `errorCode=REPLAY_PREPARATION_FAILED`. Não é enviada chamada de saída nesses casos. Falhas de transporte e respostas HTTP mantêm seus códigos e comportamentos existentes. Requisições bloqueadas pelo rate limit continuam sem gerar tentativa.

Teste de regressão adicionado para ciphertext de query corrompido, garantindo que a tentativa malsucedida apareça no histórico.

### 2.4 Contabilização do limite compartilhado por IP

A contabilização das falhas de login agora consome primeiro o bucket compartilhado de IP e depois o bucket da conta. Assim, quando o limite por conta bloqueia uma tentativa, a mesma requisição não deixa de ser contabilizada no IP compartilhado. O teste cobre a fronteira entre o primeiro slot permitido, o bloqueio da conta e o bloqueio por IP.

### 2.5 Gate mínimo de cobertura

O JaCoCo continua gerando o relatório e passa também a executar `check` durante `verify`. O build falha quando a cobertura global fica abaixo de:

- **80% de instruções** (`INSTRUCTION`);
- **50% de branches** (`BRANCH`).

Esses pisos foram definidos abaixo dos resultados observados na base integrada (91% e 65%). A CI desta branch é a validação que confirmará que os novos testes e o código continuam acima dos mínimos.

## 3. Escopo funcional disponível para o frontend

A API documentada cobre:

- Autenticação, refresh token rotativo, logout e recuperação de senha.
- Criação, listagem, atualização, desativação, exclusão e rotação de token de endpoints.
- Ingestão pública de webhooks, com preservação do payload bruto.
- Histórico global e por endpoint, detalhe e exclusão de eventos.
- Filtros por endpoint, método HTTP e intervalo de data, com paginação.
- Replay manual e síncrono, com histórico de respostas e falhas.
- Dashboard agregado, totais, eventos por dia e itens recentes.
- Rate limits, quotas de armazenamento, criptografia de dados sensíveis e retenção.

O contrato completo de rotas, parâmetros, corpos e respostas está em [API.md](API.md).

## 4. Situação dos testes e limites de validação

A base `main` executou 87 testes JUnit na CI, usando MySQL 8.4 real como serviço de teste. As 26 classes de teste cobrem autenticação, autorização, migrações, rate limits concorrentes, ingestão, criptografia, quotas, retenção, Dashboard, Replay, DNS/SSRF e configuração de produção.

Esta branch acrescenta casos de regressão para o histórico global, controle de operador do Actuator, contabilização do bucket compartilhado de IP e registro de falhas de preparação do Replay. O total final e o resultado devem ser lidos na execução de CI desta branch, não inferidos por contagem estática.

O conjunto atual é majoritariamente composto por testes unitários e de integração com Spring/MockMvc e MySQL. Ele **não equivale** a uma suíte completa de E2E em navegador, teste de carga/stress, teste externo de penetração ou validação de entrega SMTP em provedor real. Antes de produção, executar smoke tests no ambiente implantado e validar SMTP, TLS, proxy e políticas de rede.

## 5. Pontos conscientemente mantidos e riscos residuais

- **Replay síncrono:** permanece adequado ao MVP atual, com limite de frequência e timeouts. Torná-lo assíncrono exige novo contrato e processamento persistente; não é requisito para a primeira interface.
- **Armazenamento de quotas:** corrigido nesta branch com a migration V7, que cria `webhook_user_storage_usage` e faz backfill dos eventos existentes. Não são criados triggers e não é necessário conceder `SUPER` ou alterar `log_bin_trust_function_creators`. A aplicação consulta o agregado pela PK do usuário; ingestão, exclusão de evento, exclusão de endpoint e retenção atualizam o contador na mesma transação. Todos esses fluxos bloqueiam primeiro a linha do proprietário; a retenção processa lotes, bloqueia proprietários em ordem crescente e relê as linhas expiradas com `FOR UPDATE`. A CI testa a reconstrução do agregado a partir de eventos legados e a liberação de quota nos caminhos de exclusão e retenção. Em uma implantação com tráfego ativo, drenar/pausar a ingestão e atualizar todas as instâncias antigas antes de aplicar V7 e liberar tráfego com o novo código, para evitar gravações sem atualização do agregado. Executar teste de carga antes de elevar o limite padrão de 100.000 eventos por usuário.
- **Contrato OpenAPI:** `docs/API.md` continua como contrato versionado. Ainda não há geração OpenAPI/Swagger automatizada.
- **Integrações externas:** SMTP real, conectividade da CA TLS do MySQL, firewall/egress e confiança do proxy não podem ser validados somente pelos testes locais de CI.

## 6. Tarefas operacionais antes da produção

Ainda exigem configuração e validação no provedor de hospedagem:

1. Gerar e guardar `JWT_SECRET`, `INGESTION_ENCRYPTION_KEY` e `INGESTION_QUERY_ENCRYPTION_KEY` como segredos independentes, estáveis e com pelo menos 32 bytes.
2. Configurar MySQL com TLS `VERIFY_IDENTITY`, CA correta, conectividade privada, backup e teste real de restauração.
3. Configurar SMTP com autenticação e STARTTLS obrigatório; testar entrega de recuperação de senha e domínio remetente.
4. Configurar URLs HTTPS, CORS e proxy reverso confiável; garantir que o proxy sobrescreva headers encaminhados recebidos do cliente.
5. Aplicar política de egress que bloqueie redes internas, loopback, link-local e endpoints de metadados para o Replay.
6. Manter métricas não expostas por padrão. Se necessárias, configurar operador Basic, TLS e restrição de rede/ingress.
7. Criar alertas para saúde do banco, falhas 5xx, limites 429/507, backlog de retenção e falhas de e-mail.

Consulte [PRODUCTION_CHECKLIST.md](PRODUCTION_CHECKLIST.md) para o checklist detalhado. A conclusão da PR e o sucesso da CI tornam o código pronto para integração com o frontend no escopo descrito; não substituem essas verificações operacionais de produção.
