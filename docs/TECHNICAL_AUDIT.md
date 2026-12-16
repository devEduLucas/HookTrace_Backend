# Auditoria e plano de finalização — HookTrace Backend

**Repositório:** `devEduLucas/HookTrace_Backend`  
**Última base auditada:** `main` em `57f78553348db78cf10aff531e6c57f0d334c767` (16/12/2026).  
**Stack:** Java 21, Spring Boot 4.2.0, Maven 3.10.3, MySQL 8.4 e Flyway.  
**Escopo:** código de produção, seis migrations (V1–V6 nas branches de correção), configuração, documentação, workflows de CI/supply-chain e testes unitários/de integração de autenticação, ingestão, Replay, quotas e retenção.

> **Estado das correções:** as alterações desta rodada estão organizadas em três PRs de código independentes. Todas as três execuções de CI terminaram com sucesso. As PRs permanecem abertas e ainda não foram integradas à `main`; por isso, esta auditoria distingue o estado atual da base e os resultados das branches de correção.

## 1. Veredito

O backend oferece os fluxos funcionais previstos para iniciar a implementação do frontend: autenticação, endpoints de captura, ingestão, consulta de eventos, Replay, Dashboard, retenção e rate limits.

A base `main` auditada ainda não contém as três correções de segurança/produção desta rodada. Elas foram implementadas em branches e passaram individualmente pela CI, mas o resultado combinado após integração ainda precisa ser validado em uma única execução sobre a `main` atualizada.

Não existe evidência suficiente para declarar o ambiente de produção pronto até que segredos reais, SMTP, TLS do banco, egress de rede e proxies confiáveis sejam configurados e verificados no provedor de hospedagem.

## 2. Bloqueios e correções submetidas

### 2.1 Replay: DNS rebinding / SSRF

**Risco original:** `OutboundUrlPolicy` resolvia o hostname e validava os IPs, enquanto o cliente HTTP podia resolver novamente o hostname ao conectar.

**Correção submetida na PR #17:**
- `OutboundUrlPolicy.validateDestination` retorna URI, hostname e a lista exata de endereços aprovados.
- `ValidatedDnsResolver` entrega ao Apache HttpClient somente os endereços validados e rejeita qualquer hostname diferente.
- O transporte mantém o hostname original para SNI e verificação do certificado TLS.
- Redirects e retries automáticos ficam desativados; permanecem limites de conexão, resposta, headers e timeout.
- Testes cobrem respostas DNS mistas (pública + privada), uso dos endereços aprovados e recusa a um segundo hostname.

**Validação mais recente:** CI da PR #17, execução [49917433687](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49917433687), terminou com sucesso: 73 testes, zero falhas, erros ou ignorados. A análise de dependências também terminou verde em [49917434055](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49917434055).

**Limite operacional restante:** a infraestrutura ainda deve bloquear egress para loopback, redes privadas, link-local e endpoints de metadados. Pinning no cliente é uma camada de defesa, não substitui firewall/egress policy.

### 2.2 Query strings: credenciais em texto claro

**Risco original:** a query string integral era persistida em texto puro, devolvida no detalhe do evento e reaproveitada no Replay. URLs de tentativas também podiam reter esses parâmetros.

**Correção submetida na PR #17:**
- A migration V5 adiciona o armazenamento de query em ciphertext; V6 altera `replay_attempts.destination_url` para MEDIUMTEXT, evitando truncamento quando o masking expande URLs. O serviço mantém o limite da URL final enviada em 8 KiB.
- Teste de regressão reproduz Replay com query acima de 2 KiB e confirma o salvamento/consulta do histórico após o envio.
- O mascaramento de URL ocorre no mapper tanto para o detalhe da tentativa quanto para a listagem; por isso registros legados não revelam query secrets nem antes do backfill de startup.
- `QueryStringEncryptionService` protege a query original com AES-256-GCM e subchave derivada para esse propósito.
- A ingestão limita a query string a 8 KiB e persiste o ciphertext.
- A inspeção mascara nomes comuns de credenciais com `[REDACTED]`.
- O Replay autorizado descriptografa a query apenas em memória, preservando os valores enviados ao destino.
- URLs de tentativas retornadas e persistidas têm os valores reconhecidos como sensíveis mascarados; o read-time masking cobre tanto detalhe quanto listagem de registros legados, mesmo antes da execução do backfill de startup.
- `LegacyWebhookQueryMigration` migra registros antigos em lotes e mascara URLs de tentativas históricas, com marcador para execução única por banco.
- Testes cobrem encryption/decryption, adulteração de ciphertext, nonce novo, masking e o fluxo ponta a ponta.

**Validação:** CI mais recente da PR #17: 73 testes, zero falhas/erros/ignorados. O teste legado confirma masking antes e depois do backfill.

**Limite conhecido:** mascaramento por nome de parâmetro reconhece nomes comuns (api_key, token, secret, signature etc.), mas não consegue inferir todos os nomes proprietários. A lista deve ser ampliada conforme os provedores usados pelos usuários. O replay usa a query original; o histórico visual não a revela para chaves reconhecidas.

### 2.3 Rate limit compartilhado de login por IP

**Risco original:** requisições concorrentes para contas diferentes podiam ultrapassar temporariamente o bucket comum de IP, já que o lock da conta não serializava outras contas.

**Correção submetida na PR #19:**
- Falhas de login por conta e por IP passam pela sequência atômica verificar → incrementar → verificar.
- A transação preserva o contador quando a resposta é HTTP 429.
- Teste concorrente envia dez falhas para contas diferentes no mesmo IP, com limite três.

**Validação:** CI da PR #19, execução [49909038227](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49909038227), terminou com sucesso: 62 testes, zero falhas, erros ou ignorados.

### 2.4 Configuração e limites de produção

**Correção submetida na PR #18:**
- `APP_ENV=production` ativa validação de startup para segredos independentes, SMTP autenticado com STARTTLS, URLs HTTPS, CORS HTTPS público, Replay sem HTTP/endereços privados, proxy strategy, credenciais e URL de MySQL com TLS verificado (`sslMode=VERIFY_IDENTITY`).
- Quotas atômicas por usuário limitam a quantidade de eventos e bytes acumulados de payload, usando lock da linha do usuário durante verificação e inserção.
- O limite padrão é 100.000 eventos e 1 GiB de payload bruto por usuário; headers e overhead de banco não entram no cálculo.
- Ao atingir a quota, a ingestão responde HTTP 507.
- O processo de retenção registra backlog e total removido no Micrometer. Actuator mantém health/info expostos por padrão; métricas são opt-in e exigem confirmação de acesso exclusivo a operadores.
- Testes cobrem validação de ambiente, MySQL privado com TLS, quotas concorrentes entre endpoints, métricas de retenção, montagem/falha do envio SMTP com JavaMailSender simulado e proteção quando `MANAGEMENT_WEB_EXPOSURE=*` expõe todos os endpoints do Actuator.

**Validação mais recente:** CI da PR #18, execução [49920296034](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49920296034), terminou com sucesso: 74 testes, zero falhas, erros ou ignorados, incluindo dois testes do envio SMTP simulado e a regressão para exposição wildcard do Actuator. O scan OSV também passou em [49920296277](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49920296277).

**Limite operacional restante:** validação de formato no startup não prova conectividade real ao SMTP, truststore/CA do banco, egress de rede, DNS público ou funcionamento do proxy. Essas verificações estão no checklist operacional.

## 3. Endpoints e regras de negócio

A auditoria da base `main` não encontrou divergência confirmada de método HTTP, status, autenticação ou autorização nos contratos atuais:
- Cadastro de usuário retorna 201; login e refresh retornam 200; logout retorna 204.
- Endpoints são protegidos por JWT e filtrados por proprietário.
- Ingestão usa token público opaco e retorna 202.
- Listagem e detalhe de eventos são restritos ao proprietário; recurso de outro usuário retorna 404.
- Replay retorna 201 porque persiste uma tentativa mesmo quando o destino responde não-2xx ou falha de rede.
- Dashboard é protegido e valida o período.
- Exclusão de endpoint, evento e tentativa respeita integridade referencial e isolamento.

A API deve ser atualizada para incluir explicitamente HTTP 413 (corpo/query acima do limite) e 507 (quota por usuário atingida), além dos códigos já documentados.

## 4. Testes

Na base auditada `main`, a CI executou 61 testes sem falhas, erros ou ignorados em MySQL 8.4. As branches corrigidas ampliam essa suíte com casos de DNS pinning, criptografia/backfill, URL de Replay longa, quotas concorrentes e envio SMTP simulado.

As três branches de correção foram testadas separadamente:
| PR | Testes executados | Falhas | Erros | Ignorados | CI |
|---|---:|---:|---:|---:|---|
| #17 | 73 | 0 | 0 | 0 | [49917433687](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49917433687) |
| #18 | 74 | 0 | 0 | 0 | [49920296034](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49920296034) |
| #19 | 62 | 0 | 0 | 0 | [49909038227](https://github.com/devEduLucas/HookTrace_Backend/actions/runs/49909038227) |

As contagens não devem ser somadas como testes únicos, pois as branches partem da mesma base e repetem a suíte compartilhada. Depois de integrar as três PRs, o workflow deve rodar novamente sobre a `main` resultante, validando as migrations V1–V6 e todas as mudanças combinadas.

A frente de governança (#20) adiciona JaCoCo, SBOM CycloneDX, Dependabot e OSV-Scanner. A Dependency Review nativa do GitHub respondeu HTTP 403 pela API Dependency Graph; foi substituída pelo OSV-Scanner. A primeira execução apenas sobre o POM não resolveu as 18 entradas e retornou lista vazia. A configuração final removeu a varredura POM redundante e usa o SBOM CycloneDX gerado pelo Maven em cada PR, em push para main e semanalmente. O pipeline foi validado na PR temporária #23 (fechada sem merge), com 111 componentes da base, e novamente na PR temporária #25 (fechada sem merge), combinando o novo dependency `httpclient5` da PR #17 com o POM/plugins da PR #20: o SBOM gerou 114 componentes, incluiu `org.apache.httpcomponents.client5:httpclient5:5.6.5`, e OSV leu 114 packages, publicou SARIF sem achados de vulnerabilidade nesse snapshot. Os dois builds validaram JaCoCo e SBOM JSON/XML. O percentual de cobertura só deve ser avaliado depois que o relatório JaCoCo for gerado; não se deve inferir cobertura apenas pela contagem de testes.

## 5. Arquitetura e qualidade

O projeto permanece um monólito modular, organizado por domínio:
- `user` e `security`: autenticação, sessões, rate limits e recuperação.
- `endpoint`: endpoints de captura e propriedade.
- `webhook`: ingestão, persistência, inspeção, criptografia, quotas e retenção.
- `replay`: política de destino, cliente HTTP e histórico.
- `dashboard`: consultas agregadas.
- `common`: erros, DTOs comuns e política de URL de saída.

Controllers permanecem finos, regras de negócio nos serviços e persistência em repositórios. JDBC e JPA coexistem para atender consultas SQL específicas e operações de domínio, sem evidência que justifique reescrita ampla.

## 6. Estado das sete ações originais

| # | Ação/risco identificado | Resultado desta rodada |
|---|---|---|
| 1 | Query strings com tokens/credenciais em texto puro | **Corrigido na PR #17.** AES-256-GCM em repouso, masking no inspector/histórico e backfill dos registros legados. Nomes de parâmetros proprietários precisam ser adicionados ao mascarador quando aplicável. |
| 2 | SSRF por DNS rebinding durante Replay | **Corrigido na PR #17.** O cliente HTTP usa os IPs aprovados na validação DNS, mantendo hostname para SNI/TLS. **Infra pendente:** egress policy bloqueando loopback, redes privadas, link-local e metadados. |
| 3 | Replay síncrono pode ocupar request thread até o timeout | **Mantido conscientemente.** Replay é uma ação manual, limitada a 10/minuto/usuário e com timeout padrão de 10 s. Transformá-lo em job assíncrono exige novo contrato (202 + status/polling), worker persistente e decisão sobre fila/SLO; não é bloqueio para o frontend atual. |
| 4 | Chave de criptografia derivada do JWT pode perder acesso a histórico ao rotacionar | **Corrigido na PR #18 para produção.** Startup exige chaves dedicadas e distintas para JWT, headers e query, cada uma com pelo menos 32 bytes. As chaves de dados devem permanecer estáveis e ser rotacionadas somente com plano de recriptografia. Fallback derivado existe apenas para desenvolvimento local. |
| 5 | Defaults de banco/credenciais são de desenvolvimento | **Corrigido na PR #18 para produção.** Startup exige DB_URL/usuário/senha, MySQL remoto e `sslMode=VERIFY_IDENTITY`. Hosts privados são aceitos para redes privadas gerenciadas; loopback é rejeitado. |
| 6 | Duplicidade/ordem de entregas de webhook e timestamp do provedor | **Sem deduplicação intencional.** Cada requisição recebida é um evento, incluindo redeliveries do provedor; esse comportamento é adequado a uma ferramenta de tracing e mantém tentativas repetidas visíveis. A ordenação atual é por recebimento no HookTrace; timestamp do provedor só deve ser acrescentado se o produto exigir esse campo/contrato. |
| 7 | SMTP desativado por padrão pode fazer recuperação de senha parecer aceita sem envio real | **Corrigido na PR #18 para produção.** APP_ENV=production exige MAIL_ENABLED, host/porta/usuário/senha/remetente e autenticação STARTTLS. **Infra pendente:** validar entrega real, SPF/DKIM/DMARC e conectividade do provedor SMTP. |

A PR #19 também corrige o risco adicional de concorrência no bucket de rate limit compartilhado por IP: teste com dez contas diferentes no mesmo IP comprova que somente as três primeiras falhas recebem 401 quando o limite é três; as restantes recebem 429.

## 7. PRs desta rodada



- [PR #17 — Replay DNS pinning e query encryption](https://github.com/devEduLucas/HookTrace_Backend/pull/17) — aberta, CI verde.
- [PR #18 — configuração de produção, quotas e métricas](https://github.com/devEduLucas/HookTrace_Backend/pull/18) — aberta, CI verde.
- [PR #19 — rate limit de IP concorrente](https://github.com/devEduLucas/HookTrace_Backend/pull/19) — aberta, CI verde.
- [PR #20 — documentação e governança de dependências](https://github.com/devEduLucas/HookTrace_Backend/pull/20) — aberta; depende da PR #21 para remover primeiro os dois workflows OSV acidentalmente colocados na main.

- [PR #21 — limpeza dos dois workflows OSV acidentalmente adicionados à main](https://github.com/devEduLucas/HookTrace_Backend/pull/21) — aberta, CI verde; deve ser integrada antes da PR #20 para remover o conflito de arquivos.
- [PR #22 — validação temporária da configuração de métricas](https://github.com/devEduLucas/HookTrace_Backend/pull/22) — fechada após CI verde; não é uma PR de implementação e não deve ser mesclada.
- [PR #23 — validação temporária do pipeline OSV/SBOM base](https://github.com/devEduLucas/HookTrace_Backend/pull/23) — fechada sem merge após validação de 61 testes e SBOM com 111 componentes.
- [PR #24 — primeira tentativa de validação combinada](https://github.com/devEduLucas/HookTrace_Backend/pull/24) — fechada sem merge devido conflito com os workflows temporários de main; substituída pela #25.
- [PR #25 — validação combinada de httpclient5 + SBOM](https://github.com/devEduLucas/HookTrace_Backend/pull/25) — fechada sem merge após 61 testes e scan OSV de 114 packages, com SARIF sem achados nesse snapshot.

Nenhuma PR de implementação foi integrada à `main` sem autorização do responsável.

## 8. Conclusão operacional

O conjunto de funcionalidades do backend é suficiente para o frontend consumir os contratos documentados após as PRs serem revisadas e integradas. Isso não equivale a uma liberação de produção: ainda é preciso aplicar segredos reais, SMTP, TLS/MySQL, proxy confiável, egress policy, monitoramento e alertas no provedor de hospedagem.

Consulte [docs/PRODUCTION_CHECKLIST.md](PRODUCTION_CHECKLIST.md) antes do deploy.
