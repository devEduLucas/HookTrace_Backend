# Checklist de implantação — HookTrace Backend

Este checklist separa o que o código valida no startup do que precisa ser configurado e comprovado no provedor de hospedagem. Não versionar valores de segredos neste repositório.

## 1. Banco de dados

- [ ] Criar MySQL 8.4 gerenciado e banco dedicado para o HookTrace.
- [ ] Criar usuário exclusivo, com privilégios mínimos para a aplicação e migrations.
- [ ] Configurar `DB_URL` usando JDBC MySQL e TLS com verificação de identidade do servidor, por exemplo:

  `jdbc:mysql://<host-mysql>:3306/hooktrace_db?sslMode=VERIFY_IDENTITY&serverTimezone=UTC`

- [ ] Configurar `DB_USERNAME` e `DB_PASSWORD` reais; não reutilizar credenciais do Compose ou do `.env.example`.
- [ ] Configurar certificados CA/truststore necessários para que o Connector/J valide a identidade do servidor.
- [ ] Configurar backups automáticos, retenção de backups e um teste documentado de restauração.
- [ ] Antes de aplicar V7 em uma base com tráfego, drenar/pausar a ingestão e atualizar todas as instâncias antigas para evitar gravações sem atualização do agregado. Aplicar a migration, iniciar o código que mantém os contadores e só então liberar ingestão; comparar os agregados com `COUNT(*)`/`SUM(content_length)` em uma amostra por usuário. Não são necessários triggers nem privilégios `SUPER`.
- [ ] Confirmar conectividade privada entre a aplicação e o banco; não expor o banco diretamente à internet.

O startup com `APP_ENV=production` valida a presença do URL/usuário/senha e exige `sslMode=VERIFY_IDENTITY`. Essa validação não prova que a CA instalada, as credenciais ou a conectividade estejam corretas; confirme com o deploy real.

## 2. Segredos criptográficos e autenticação

- [ ] Gerar `JWT_SECRET` forte com pelo menos 32 bytes.
- [ ] Gerar `INGESTION_ENCRYPTION_KEY` própria, aleatória e com pelo menos 32 bytes.
- [ ] Gerar `INGESTION_QUERY_ENCRYPTION_KEY` própria, aleatória e com pelo menos 32 bytes.
- [ ] Garantir que as três chaves sejam distintas entre si.
- [ ] Guardar as chaves em secret manager e restringir o acesso ao serviço.
- [ ] Fazer backup seguro das duas chaves de criptografia.
- [ ] Documentar procedimento de rotação/recriptografia antes de substituir qualquer chave.
- [ ] Configurar `JWT_EXPIRATION=PT15M` ou outro valor aprovado pelo produto.
- [ ] Configurar duração de refresh token e tokens de recuperação de acordo com a política de sessão.

Perder ou trocar uma chave de criptografia sem recriptografar dados históricos impede a descriptografia dos headers/querys já armazenados. A migration V5 faz o backfill de queries antigas no primeiro startup após a migration; faça snapshot/backup do banco antes da primeira implantação que contenha esse backfill.

## 3. URLs públicas, CORS e proxy reverso

- [ ] Configurar `APP_INGEST_BASE_URL` com a URL HTTPS pública da API e caminho `/api/v1/ingest`.
- [ ] Configurar `PASSWORD_RESET_URL` com URL HTTPS pública do frontend.
- [ ] Configurar `CORS_ALLOWED_ORIGINS` com origens HTTPS exatas, sem caminhos e sem curingas.
- [ ] Configurar `APP_ENV=production`.
- [ ] Manter `SERVER_REQUEST_HEADER_FORWARDED_STRATEGY=web-server`.
- [ ] Configurar `SERVER_TOMCAT_REMOTEIP_INTERNAL_PROXIES` e/ou `SERVER_TOMCAT_REMOTEIP_TRUSTED_PROXIES` para os IPs/CIDRs reais do proxy de entrada, quando os padrões não representarem sua infraestrutura.
- [ ] Configurar o proxy de borda para remover `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Proto` e demais `X-Forwarded-*` enviados pelo cliente e escrever os valores confiáveis.
- [ ] Garantir que a aplicação não esteja exposta diretamente a tráfego não confiável quando depender do proxy para determinar IP/HTTPS.

## 4. SMTP e recuperação de senha

- [ ] Configurar `MAIL_ENABLED=true`.
- [ ] Configurar `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD` e `MAIL_FROM`.
- [ ] Manter `MAIL_SMTP_AUTH=true`, `MAIL_SMTP_STARTTLS=true` e `MAIL_SMTP_STARTTLS_REQUIRED=true`.
- [ ] Configurar `MAIL_SMTP_CONNECTION_TIMEOUT`, `MAIL_SMTP_TIMEOUT` e `MAIL_SMTP_WRITE_TIMEOUT`.
- [ ] Confirmar que o provedor permite saída SMTP/STARTTLS e que as credenciais têm permissão de envio.
- [ ] Executar um teste de recuperação real com uma conta de teste e verificar entrega, URL, fragmento `#token=` e expiração.
- [ ] Confirmar domínio remetente, SPF, DKIM e DMARC conforme o provedor de e-mail.

O startup valida presença e opções TLS, mas não envia e-mail de teste. A confirmação de conectividade e entrega deve ser feita durante o rollout.

## 5. Proteção de Replay e egress de rede

- [ ] Manter `REPLAY_ALLOW_HTTP=false`.
- [ ] Manter `REPLAY_ALLOW_PRIVATE_ADDRESSES=false`.
- [ ] Configurar regras de egress para negar loopback, redes privadas, link-local, multicast e endereços de metadados IPv4/IPv6.
- [ ] Não permitir acesso de saída ao serviço de metadados do provedor de nuvem.
- [ ] Permitir apenas DNS e destinos externos necessários à operação.
- [ ] Validar Replay contra um endpoint HTTPS público controlado.
- [ ] Confirmar que redirects não são seguidos e que falhas/timeouts aparecem no histórico.
- [ ] Fazer teste de segurança em ambiente controlado para confirmar que destinos internos e metadados continuam inacessíveis.

O cliente de Replay fixa na conexão os IPs aprovados durante a validação, mantendo o hostname original para SNI e validação do certificado. A política de egress continua necessária como segunda camada.

## 6. Limites, retenção e observabilidade

- [ ] Definir `INGESTION_MAX_BODY_BYTES` (padrão 1 MiB).
- [ ] Definir `EVENT_STORAGE_MAX_EVENTS_PER_USER` (padrão 100.000).
- [ ] Definir `EVENT_STORAGE_MAX_PAYLOAD_BYTES_PER_USER` (padrão 1 GiB).
- [ ] Definir `EVENT_RETENTION_DAYS` (padrão 90; valor 0 desativa retenção).
- [ ] Rever `REGISTER_IP_MAX_REQUESTS`, `LOGIN_*`, `PASSWORD_RESET_*`, `INGESTION_RATE_LIMIT_*` e `REPLAY_RATE_LIMIT_*` para a carga esperada.
- [ ] Manter Actuator com health/info apenas por padrão. Para expor métricas, configurar `MANAGEMENT_WEB_EXPOSURE=health,info,metrics`, `MANAGEMENT_METRICS_OPERATOR_USERNAME` e `MANAGEMENT_METRICS_OPERATOR_PASSWORD` (entre 32 e 72 bytes UTF-8, exclusivo para operador e compatível com o limite do BCrypt).
- [ ] Restringir `/actuator/metrics` por ingress/rede, permitir somente TLS e guardar a senha do operador em secret manager. A autenticação é HTTP Basic dedicada; JWT de usuário da aplicação não autoriza métricas. Os demais endpoints Actuator permanecem bloqueados, inclusive com wildcard.
- [ ] Criar alertas para backlog de retenção crescente, falha de limpeza, falhas 5xx, excesso de 429/507, saúde do banco e falha de e-mail.
- [ ] Verificar que a limpeza diária às 03:17 UTC (autenticação) e 04:17 UTC (eventos) está ocorrendo.
- [ ] Confirmar que as tentativas de Replay são apagadas em cascata com o evento.

As métricas específicas de retenção são `hooktrace.retention.expired.events.pending` e `hooktrace.retention.expired.events.deleted`. O limite de bytes mede o payload bruto acumulado por usuário; não inclui headers, índices ou overhead do banco.

## 7. Deploy e validação final

- [ ] Revisar e integrar a PR da branch `fix/close-backend-audit-gaps` somente depois de todos os checks ficarem verdes.
- [ ] Após o merge autorizado, executar `./mvnw --batch-mode --no-transfer-progress clean verify` na `main`, com MySQL 8.4, e confirmar o resultado combinado.
- [ ] Confirmar que Flyway aplicou V1–V7 e que o backfill de query legada concluiu.
- [ ] Confirmar `/actuator/health` saudável.
- [ ] Verificar os artefatos de cobertura JaCoCo e SBOM CycloneDX produzidos pelo pipeline.
- [ ] Fazer smoke test de registro/login, criação de endpoint, ingestão, histórico global e por endpoint, filtros, inspeção, Replay (incluindo erro de preparação), Dashboard e recuperação de senha.
- [ ] Confirmar que `/actuator/metrics` rejeita acesso anônimo e JWT comum e aceita somente o operador Basic dedicado; confirmar que outros endpoints Actuator permanecem bloqueados.
- [ ] Executar uma ingestão maior que o limite e confirmar 413; exceder quota de armazenamento e confirmar 507; exceder rate limit e confirmar 429/Retry-After.
- [ ] Confirmar políticas de backup, restauração, retenção, alertas e acesso operacional.
- [ ] Registrar as variáveis e responsáveis operacionais em cofre/documentação interna, nunca em arquivos versionados.

A aplicação pode ser integrada ao frontend depois que a PR de conclusão for aprovada e integrada e a suíte combinada passar na `main`. A declaração de produção pronta depende também de concluir os itens de infraestrutura acima.
