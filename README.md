# HookTrace — Backend

> Plataforma para recebimento, inspeção, teste e monitoramento de Webhooks.
>
> **Tagline:** Understand every request.

[![Java](https://img.shields.io/badge/Java-21-orange?logo=openjdk)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-4.2.0-6DB33F?logo=springboot)](https://spring.io/projects/spring-boot)
[![Maven](https://img.shields.io/badge/Maven-3.10.3-C71A36?logo=apachemaven)](https://maven.apache.org/)
[![MySQL](https://img.shields.io/badge/Database-MySQL%208-4479A1?logo=mysql)](https://www.mysql.com/)

O **HookTrace Backend** é a API responsável por receber requisições HTTP enviadas por serviços externos, registrar os eventos, disponibilizar os dados para inspeção e permitir que desenvolvedores reproduzam requisições (Replay) contra seus próprios serviços.

> **Status atual:** o backend inclui autenticação e recuperação de senha, gerenciamento de endpoints, ingestão e inspeção de eventos, Replay manual com histórico, Dashboard agregado, filtros de eventos, rate limits e retenção configurável. O access JWT expira em 15 minutos por padrão. O processamento de Replay é síncrono; filas, retentativas automáticas e atualização em tempo real continuam fora do escopo atual.

---

## 1. Contexto e problema

Sistemas como gateways de pagamento, plataformas de e-commerce e serviços de terceiros usam Webhooks para notificar outras aplicações quando um evento acontece.

Por exemplo, uma plataforma pode enviar uma requisição HTTP para avisar que um pagamento foi aprovado:

```json
{
  "event": "payment.approved",
  "paymentId": "12345",
  "amount": 150.00,
  "status": "approved"
}
```

Durante o desenvolvimento de integrações, nem sempre é fácil descobrir:

- Se a requisição chegou ao destino.
- Quais headers, parâmetros e dados foram enviados.
- Qual resposta HTTP foi retornada.
- Por que uma tentativa falhou.
- Como reproduzir uma requisição para depurar uma integração.

O HookTrace pretende oferecer um ambiente centralizado para inspecionar essas chamadas e testar novamente seu processamento.

## 2. Como o produto deverá funcionar

1. Um usuário autenticado cria um endpoint de captura no HookTrace.
2. O HookTrace gera uma URL pública exclusiva para esse endpoint.
3. O usuário configura essa URL no serviço externo que enviará os Webhooks.
4. Quando o serviço externo envia uma requisição, a API registra o método, os headers permitidos, os parâmetros, o corpo e o horário de recebimento.
5. O usuário consulta o evento no painel web.
6. Para depuração, o usuário configura um destino próprio e solicita um Replay.
7. O HookTrace envia uma nova requisição ao destino e registra o resultado sem sobrescrever o evento original.

**Recebimento e Replay são fluxos diferentes:**

- **Ingestão:** recebe e registra a requisição enviada ao endpoint público do HookTrace.
- **Replay:** envia os dados de um evento já registrado para uma URL de destino configurada pelo usuário.

O HookTrace não é um gateway de pagamentos e não deve executar automaticamente operações de negócio do sistema externo.

## 3. Escopo funcional

Os itens desta seção descrevem o comportamento esperado. O roadmap indica o que ainda precisa ser desenvolvido.

### 3.1. Autenticação e usuários

- Cadastro por `POST /api/v1/auth/register`.
- Login por `POST /api/v1/auth/login`.
- Consulta do usuário autenticado por `GET /api/v1/auth/me`.
- Renovação da sessão por `POST /api/v1/auth/refresh`, com rotação do refresh token.
- Logout por `POST /api/v1/auth/logout`, revogando a família do refresh token.
- E-mails normalizados para minúsculas e espaços externos removidos.
- E-mail único, com resposta HTTP 409 quando já cadastrado.
- Senhas armazenadas com BCrypt; mínimo de 8 caracteres e limite de 72 bytes UTF-8.
- JWT assinado com HS256 e expiração configurável por `JWT_EXPIRATION` (padrão `PT15M`). O access token não é revogado imediatamente no logout ou na redefinição de senha; ele continua válido até expirar, por isso o padrão de 15 minutos reduz essa janela, mas não a elimina.
- Refresh tokens opacos, aleatórios, armazenados somente como SHA-256 e com expiração configurável.
- Reutilização de token de refresh já rotacionado revoga toda a família de sessão.
- Cadastro, login, refresh, recuperação e health são públicos; demais rotas de API exigem JWT.
- A resposta de usuário não expõe hash de senha ou tokens persistidos.

### 3.2. Proteções de autenticação

- Tentativas de login limitadas por conta e por IP, com bloqueio temporário e HTTP 429.
- Cadastro limitado por IP (padrão: 20 requisições por hora); ao exceder o limite, retorna HTTP 429.
- Os contadores de falha por conta e IP usam operações atômicas no MySQL; requisições concorrentes distribuídas entre contas diferentes não ultrapassam o limite compartilhado do IP.
- O rate limiter persiste contadores no MySQL e guarda HMAC dos identificadores, sem e-mail/IP em claro.
- Falhas de login para e-mail inexistente e senha incorreta retornam a mesma resposta.
- Solicitação de recuperação retorna a mesma mensagem para contas existentes e inexistentes.
- O endpoint de recuperação possui limites próprios por conta e IP.
- Tokens de recuperação são aleatórios, armazenados por hash SHA-256, expiram e só podem ser usados uma vez.
- Após redefinir senha, todos os refresh tokens do usuário são revogados.

### 3.3. Recuperação de senha

- Solicitação por `POST /api/v1/auth/password/forgot` (HTTP 202).
- Redefinição por `POST /api/v1/auth/password/reset` (HTTP 204).
- O envio é feito por SMTP quando `MAIL_ENABLED=true`.
- O link utiliza um fragmento `#token=...` para não enviar o token ao servidor do front-end em requisições HTTP.
- O front-end deve ler o token no fragmento da URL e enviá-lo no corpo da requisição de reset.
- Em desenvolvimento, o envio fica desativado até configurar SMTP.

### 3.4. Endpoints de captura

- Criar, listar, consultar, ativar, desativar e excluir endpoints (implementado).
- Gerar tokens públicos únicos e imprevisíveis; somente o hash SHA-256 é persistido.
- Associar cada endpoint ao usuário proprietário.
- O endpoint público só recebe chamadas enquanto estiver ativo; tokens desconhecidos e endpoints desativados retornam HTTP 404.
- Cada usuário pode manter até 50 endpoints ativos ou inativos (configurável); ao exceder o limite, a API retorna HTTP 409.
- A URL de captura pode ser rotacionada por `POST /api/v1/endpoints/{id}/rotate-token`. A nova URL é retornada uma única vez, o token anterior deixa de funcionar e os eventos já capturados são mantidos.

### 3.5. Eventos recebidos

A rota pública aceita métodos HTTP em `/api/v1/ingest/{publicToken}`. Ela não exige JWT porque é chamada diretamente pelos serviços externos.

Cada evento armazena:

- Método HTTP, headers não sensíveis e Content-Type.
- Query string original criptografada em repouso com AES-256-GCM; o valor é descriptografado apenas em memória durante Replay autorizado. Na inspeção, parâmetros com nomes sensíveis comuns são mascarados.
- Corpo bruto em bytes, sem assumir que o payload é JSON.
- Comprimento real do corpo e horário de recebimento.
- Endpoint de captura que recebeu a requisição.

O limite padrão do corpo é 1 MiB (`INGESTION_MAX_BODY_BYTES`), configurável até o limite de armazenamento `MEDIUMBLOB` do MySQL. Corpos acima do limite são rejeitados com HTTP 413 e não geram eventos.

Headers sensíveis são identificados por trechos no nome (por exemplo, `auth`, `cookie`, `token`, `secret`, `signature`, `hmac`, `password` e `api-key`) e armazenados separadamente usando AES-256-GCM. Isso também cobre nomes específicos de provedores, como `X-Gitlab-Token`. A representação retornada pela API mostra o marcador `[ENCRYPTED]`, nunca os valores em texto puro.

O limite de abuso padrão é de 120 requisições por minuto para cada endpoint de captura (`INGESTION_RATE_LIMIT_MAX_REQUESTS` e `INGESTION_RATE_LIMIT_WINDOW`). Ao exceder, a rota retorna HTTP 429 com `Retry-After`.

Os parsers globais de multipart e de formulários PUT/PATCH/DELETE ficam desativados para que não consumam o corpo antes da ingestão. A rota de captura armazena o corpo bruto em bytes, inclusive quando o `Content-Type` é formulário ou multipart; ela não interpreta esses formatos. Os endpoints próprios do HookTrace continuam usando contratos JSON.

### 3.6. Inspeção e consulta

- Listar eventos do endpoint autenticado por `GET /api/v1/endpoints/{id}/events`.
- Consultar um evento próprio por `GET /api/v1/events/{id}`.
- Paginar com `page` (padrão 0) e `size` (padrão 25, máximo 100).
- Retornar headers e parâmetros de query sensíveis mascarados e o corpo em Base64 para preservar bytes arbitrários.
- Restringir cada consulta ao proprietário do endpoint; IDs de outros usuários retornam HTTP 404.
- Preservar o evento original durante toda a sua vida útil.

A listagem aceita filtros opcionais por método HTTP (`httpMethod`) e período (`from` e `to`, instantes ISO-8601 em UTC). A apresentação/realce de JSON permanece responsabilidade do frontend.

### 3.7. Replay

- Configurar um destino padrão por endpoint ou informar um destino alternativo em uma chamada.
- Reenviar método, payload, query string original protegida, headers não hop-by-hop e headers sensíveis descriptografados apenas em memória para a chamada. As URLs apresentadas no histórico mascaram parâmetros reconhecidos como credenciais.
- Registrar cada tentativa, inclusive falhas de conexão e timeouts.
- Registrar status HTTP, duração, headers de resposta permitidos e corpo limitado.
- Manter o evento original imutável e restringir histórico/detalhes ao proprietário.
- Aplicar limite de 10 tentativas por minuto/usuário por padrão, timeout de conexão de 3 s e timeout da chamada de 10 s.
- Validar todos os endereços DNS e fixar no transporte os IPs aprovados durante essa validação, mantendo hostname original para SNI e verificação TLS.
- Seguir redirects desativados; aceitar HTTPS por padrão; rejeitar destinos locais/privados/reservados. A política de egress da infraestrutura continua necessária como defesa em profundidade.
- O Replay é síncrono e manual. Não há fila, retentativa automática ou execução em background.

### 3.8. Dashboard

`GET /api/v1/dashboard` retorna, por período, quantidade de endpoints, eventos, tentativas de Replay, sucessos e falhas; série diária de eventos; até 10 eventos recentes e até 10 tentativas recentes. O padrão é uma janela móvel de sete dias e o máximo aceito é 90 dias.

### 3.9. Evoluções futuras

- Atualização do painel em tempo real.
- Processamento assíncrono.
- Retentativas automáticas, com política e limites configuráveis.
- Métricas e monitoramento operacional.

---

## 4. Tecnologias e dependências atuais

As versões abaixo foram conferidas no `pom.xml` e no Maven Wrapper deste repositório.

| Tecnologia | Uso |
|---|---|
| Java 21 | Linguagem e runtime |
| Spring Boot 4.2.0 | Base da aplicação |
| Spring WebMVC | Construção de APIs HTTP/REST |
| Spring Security | Autenticação e autorização |
| Spring Security OAuth2 Resource Server / Nimbus JOSE | Validação e emissão de JWT |
| Spring Data JPA | Persistência e acesso a dados |
| Hibernate | ORM utilizado pelo JPA |
| MySQL Connector/J | Driver JDBC do MySQL |
| MySQL 8 | Banco relacional configurado para desenvolvimento e CI |
| Flyway | Versionamento do schema |
| Lombok | Redução de código repetitivo |
| Spring Boot Actuator | Endpoints de saúde e observabilidade |
| Spring Boot DevTools | Apoio ao desenvolvimento |
| Maven Wrapper 3.3.4 | Execução padronizada do Maven |
| Maven 3.10.3 | Distribuição configurada no Wrapper |
| JUnit / Spring Boot Test | Testes automatizados |

### Dependências já presentes

- `spring-boot-starter-actuator`
- `spring-boot-starter-data-jpa`
- `spring-boot-starter-flyway`
- `spring-boot-starter-security`
- `spring-boot-starter-security-oauth2-resource-server`
- `spring-boot-starter-mail`
- `spring-boot-starter-validation`
- `spring-boot-starter-webmvc`
- `flyway-mysql`
- `mysql-connector-j`
- `lombok`
- `spring-boot-devtools`
- Starters de teste do Spring Boot para os módulos correspondentes.

### Dependências que poderão ser adicionadas quando necessárias

| Dependência / tecnologia | Finalidade | Situação |
|---|---|---|
| Springdoc OpenAPI | Documentação Swagger/OpenAPI | Planejada |
| Testcontainers | Testes de integração com MySQL real em container | Futura |
| Redis | Cache, controle temporário ou coordenação | Futura |
| RabbitMQ | Processamento assíncrono | Futura |
| WebSocket | Atualização em tempo real | Futura |

Não adicionar essas dependências automaticamente. Primeiro identificar a necessidade e avaliar a compatibilidade com a versão do Spring Boot utilizada.

**Banco de dados:** MySQL 8 é a escolha do projeto. PostgreSQL não faz parte da configuração planejada.

---

## 5. Arquitetura e organização do código

A primeira versão deverá seguir um **monólito modular**. Não separar em microsserviços sem uma justificativa concreta de escala, isolamento ou operação.

A organização proposta por domínio é:

```text
src/main/java/com/hooktrace/
├── config/       # Configurações da aplicação
├── security/     # Autenticação, autorização e filtros
├── common/       # Componentes compartilhados e tratamento de erros
├── user/         # Usuários e autenticação
├── endpoint/     # Endpoints de captura
├── webhook/      # Ingestão e consulta de eventos
├── replay/       # Reenvio e histórico de tentativas
└── dashboard/    # Indicadores e consultas agregadas
```

Cada domínio poderá conter, conforme a complexidade real:

- `controller/`: entrada HTTP e contratos da API.
- `service/`: regras de negócio e casos de uso.
- `repository/`: persistência.
- `entity/`: entidades JPA.
- `dto/`: objetos de entrada e saída.
- `mapper/`: conversões entre DTOs e entidades.

Não criar todas essas pastas mecanicamente para todos os módulos. A estrutura deve acompanhar as necessidades reais e evitar abstrações vazias.

### Fluxo de ingestão implementado

```text
Sistema externo
     |
     | HTTP request
     v
Endpoint público de ingestão
     |
     v
Identificação e validação do endpoint
     |
     v
Validação de tamanho e conteúdo
     |
     v
Registro do evento
     |
     v
MySQL
     |
     v
Consulta pelo painel web
```

### Fluxo de Replay implementado

```text
Usuário autenticado
     |
     v
Solicitação de Replay
     |
     v
Verificação de propriedade do evento
     |
     v
Validação segura do destino
     |
     v
Envio de nova requisição HTTP
     |
     v
Registro da tentativa e da resposta
```

---

## 6. Modelo de dados conceitual

O modelo inicial deverá considerar pelo menos as entidades abaixo. Os campos são conceituais e poderão ser ajustados antes das migrations.

### User

Representa a conta do usuário.

- Identificador.
- Nome.
- E-mail único.
- Hash da senha.
- Datas de criação e atualização.

### WebhookEndpoint

Representa um endereço de captura pertencente a um usuário.

- Identificador interno.
- Usuário proprietário.
- Nome e descrição opcional.
- Token público imprevisível.
- Estado ativo/inativo.
- Destino de Replay, quando configurado.
- Datas de criação e atualização.

### WebhookEvent

Representa uma requisição recebida.

- Identificador.
- Endpoint de origem.
- Método HTTP.
- Headers não sensíveis em JSON e headers sensíveis criptografados com AES-256-GCM.
- Query string original preservada sem normalização.
- Payload bruto em bytes, limitado por configuração.
- Content-Type.
- Data e horário de recebimento.

### ReplayAttempt

Representa uma tentativa de reenvio.

- Identificador.
- Evento de origem.
- URL de destino efetivamente utilizada.
- Status HTTP, quando houver resposta.
- Dados de resposta permitidos e limitados.
- Duração.
- Resultado.
- Mensagem de erro, quando aplicável.
- Data e horário da tentativa.

Regras de integridade:

- Todo endpoint pertence a um usuário.
- Todo evento pertence a um endpoint.
- Toda tentativa de Replay referencia um evento.
- Consultas e alterações devem validar a propriedade do recurso.
- O evento original não deve ser sobrescrito por um Replay.
- Índices devem ser definidos para relações e filtros frequentes.
- Payloads e respostas precisam de limites de armazenamento e políticas de retenção.

---

## 7. API — contratos disponíveis

A referência completa com métodos, autenticação, payloads e exemplos de respostas está em [docs/API.md](docs/API.md).


As rotas abaixo descrevem os contratos ativos da API. Todas exigem JWT, exceto cadastro, login, refresh, recuperação de senha, health e a rota pública de ingestão.

### Autenticação

| Método | Rota | Objetivo |
|---|---|---|
| POST | `/api/v1/auth/register` | Cadastrar usuário |
| POST | `/api/v1/auth/login` | Autenticar usuário |
| GET | `/api/v1/auth/me` | Consultar usuário autenticado |
| POST | `/api/v1/auth/refresh` | Rotacionar refresh token |
| POST | `/api/v1/auth/logout` | Revogar a família de refresh tokens |
| POST | `/api/v1/auth/password/forgot` | Solicitar redefinição de senha |
| POST | `/api/v1/auth/password/reset` | Redefinir senha com token de uso único |

### Endpoints

| Método | Rota | Objetivo | Status |
|---|---|---|---|
| POST | `/api/v1/endpoints` | Criar endpoint e retornar a URL de captura (token exibido uma única vez) | Implementado |
| GET | `/api/v1/endpoints` | Listar endpoints do usuário autenticado | Implementado |
| GET | `/api/v1/endpoints/{id}` | Consultar endpoint próprio | Implementado |
| PUT | `/api/v1/endpoints/{id}` | Atualizar nome, descrição e estado ativo | Implementado |
| POST | `/api/v1/endpoints/{id}/rotate-token` | Invalidar a URL antiga e emitir uma nova URL de captura | Implementado |
| PUT | `/api/v1/endpoints/{id}/destination` | Configurar destino padrão de Replay (`{"destinationUrl":"https://..."}`) | Implementado |
| DELETE | `/api/v1/endpoints/{id}/destination` | Limpar o destino padrão | Implementado |
| DELETE | `/api/v1/endpoints/{id}` | Excluir endpoint próprio e seus dados associados | Implementado |

### Ingestão

| Método | Rota | Objetivo | Status |
|---|---|---|---|
| Qualquer método HTTP suportado | `/api/v1/ingest/{publicToken}` | Receber e persistir um evento | Implementado |

A ingestão é pública no sentido de não exigir login do remetente. O token é validado por hash, o endpoint precisa estar ativo e o corpo é limitado por configuração. O sucesso retorna HTTP 202 com `eventId`, `receivedAt` e `contentLength`.

### Eventos

| Método | Rota | Objetivo | Status |
|---|---|---|---|
| GET | `/api/v1/endpoints/{id}/events?page=0&size=25&httpMethod=POST&from=...&to=...` | Listar eventos próprios com paginação e filtros opcionais | Implementado |
| GET | `/api/v1/events/{id}` | Consultar detalhes de evento próprio | Implementado |
| DELETE | `/api/v1/events/{id}` | Excluir evento próprio e suas tentativas associadas | Implementado |

O corpo retornado no detalhe é Base64 (`payloadBase64`). Os valores de headers sensíveis nunca são incluídos na resposta.

### Replay

| Método | Rota | Entrada | Saída |
|---|---|---|---|
| POST | `/api/v1/events/{id}/replay` | Corpo opcional `{"destinationUrl":"https://destino.exemplo/webhook"}`. Sem corpo/destino usa o destino configurado no endpoint. | HTTP 201 e tentativa com `id`, `eventId`, `destinationUrl`, `responseStatus`, `responseHeaders`, `responseBodyBase64`, `responseBodyLength`, `responseBodyTruncated`, `durationMs`, `successful`, `errorCode`, `errorMessage`, `attemptedAt`. |
| GET | `/api/v1/events/{id}/replays?page=0&size=25` | Paginação (máximo 100). | Página de tentativas, sem conteúdo integral da resposta. |
| GET | `/api/v1/replays/{attemptId}` | ID da tentativa. | Detalhe da tentativa, incluindo corpo de resposta em Base64. |

O corpo do Replay pode omitir `destinationUrl` para usar a URL salva. A query string original do evento é anexada à URL de destino. Respostas são limitadas a 64 KiB por padrão; headers de resposta sensíveis e hop-by-hop são omitidos. HTTP 2xx define `successful=true`; respostas não 2xx são persistidas com `errorCode=HTTP_STATUS`. Falhas de rede também geram uma tentativa persistida.

### Dashboard

| Método | Rota | Entrada | Saída |
|---|---|---|---|
| GET | `/api/v1/dashboard?from=...&to=...` | Instantes ISO-8601 opcionais; sem parâmetros usa os últimos sete dias. Máximo de 90 dias. | `from`, `to`, `totals`, `eventsByDay`, `recentEvents` e `recentReplays`. `totals` contém endpoints, events, replayAttempts, successfulReplays e failedReplays. |

### Formato padrão de erro

As falhas da API usam `timestamp`, `status`, `error`, `message` e `path`. Recursos inexistentes ou pertencentes a outro usuário retornam HTTP 404. Rate limits retornam HTTP 429 com `Retry-After`.

---

## 8. Segurança — requisitos obrigatórios

Segurança é parte central do produto, especialmente porque o HookTrace recebe dados externos e realiza requisições HTTP de saída.

### Isolamento entre usuários

- Um usuário só pode consultar e modificar seus próprios endpoints, eventos e tentativas.
- Não confiar apenas em IDs enviados pelo front-end.
- Validar a propriedade do recurso no back-end em cada operação.
- Evitar exposição de existência de recursos pertencentes a terceiros.

### Ingestão pública

- Utilizar tokens públicos de alta entropia, não IDs sequenciais; somente o hash SHA-256 é armazenado.
- Aplicar limite de corpo (padrão 1 MiB) e rejeitar payload excessivo antes de persistir.
- Tratar headers, parâmetros e payloads como entrada não confiável.
- Excluir headers hop-by-hop e criptografar valores sensíveis com AES-256-GCM; respostas de consulta mostram apenas `[ENCRYPTED]`.
- Preservar a query string original sem decodificação ou reordenação.
- A query string original é armazenada em texto puro; não envie credenciais, tokens ou segredos em parâmetros de URL. A criptografia de headers não protege valores colocados na URL.
- Evitar registrar tokens, credenciais ou payloads em logs.
- Definir políticas de retenção e exclusão; o backend aplica a retenção configurada por EVENT_RETENTION_DAYS (90 dias por padrão).

### Replay e proteção contra SSRF

Replay cria um risco de **Server-Side Request Forgery (SSRF)**. A implementação aceita somente HTTP/HTTPS (HTTPS por padrão), rejeita credenciais embutidas na URL, `localhost`, hostnames locais, loopback, redes privadas, link-local, multicast, faixas reservadas, IPv6 de transição/6to4 e endereços de metadados quando resolvidos. A política de destino é verificada ao salvar e novamente antes do envio. Redirects e proxies do sistema são desativados; há timeout de conexão/chamada e corpo de resposta limitado.

**Limitação que exige atenção:** a validação DNS e a resolução interna feita pelo `HttpClient` são etapas separadas, portanto ainda existe uma janela teórica de DNS rebinding. Em produção, aplique também firewall/egress policy para impedir conexões do serviço a redes privadas, link-local e metadados. Para instalações que precisem chamar hosts fixos, configure uma allowlist de destinos na infraestrutura. Não habilite `REPLAY_ALLOW_PRIVATE_ADDRESSES` em produção. Headers sensíveis capturados são descriptografados apenas em memória e encaminhados ao destino escolhido para reproduzir a chamada original; credenciais internas do HookTrace nunca são adicionadas.

### IP do cliente e proxies reversos

O rate limiter de login usa o endereço remoto resolvido pelo servidor (HttpServletRequest.getRemoteAddr()), não lê diretamente o cabeçalho enviado pelo cliente.

- Spring Boot 4.2 usa a propriedade `server.request.header.forwarded.strategy=web-server`, delegando o tratamento ao servidor HTTP (Tomcat).
- O Tomcat só processa `X-Forwarded-For` quando o proxy que abriu a conexão está na lista de proxies internos/confiáveis configurada.
- O padrão do Tomcat reconhece algumas redes privadas e loopback. Em produção, ajuste `SERVER_TOMCAT_REMOTEIP_INTERNAL_PROXIES` para os endereços/CIDRs reais do proxy de entrada quando os padrões não corresponderem à infraestrutura.
- `SERVER_TOMCAT_REMOTEIP_TRUSTED_PROXIES` pode definir proxies intermediários confiáveis presentes na cadeia encaminhada.
- O proxy na borda deve remover os cabeçalhos `Forwarded` e `X-Forwarded-*` recebidos do cliente e escrever seus próprios valores. Não exponha a aplicação diretamente a tráfego não confiável e nunca configure uma lista de proxies vazia para confiar em qualquer origem.

Não confie em `X-Forwarded-For` sem controlar o proxy que o encaminha. A estratégia `web-server` não transforma, por si só, qualquer cabeçalho recebido em identidade confiável.

### Autenticação e segredos

- Senhas são armazenadas com BCrypt, nunca em texto puro.
- `JWT_SECRET` é obrigatório e deve possuir pelo menos 32 bytes.
- Refresh e password reset tokens são aleatórios, têm expiração e são armazenados somente como SHA-256.
- Refresh tokens são rotacionados; reutilização de token revogado invalida a família.
- Rate limiting é persistido no MySQL; identificadores são HMACados antes de serem gravados.
- Falhas de login são limitadas por conta e IP; erros não revelam se o e-mail existe.
- Nunca registrar senhas, tokens, links de reset ou credenciais.
- Nunca versionar segredos.
- Manter respostas de erro sem stack traces ou informações internas em produção.

### Limitações e decisões antes de produção

- O bloqueio por conta pode ser provocado por terceiros que errem a senha repetidamente. Avalie CAPTCHA ou um limite que combine conta e IP para reduzir esse risco.
- O cadastro retorna HTTP 409 quando o e-mail já existe, o que permite inferir se uma conta está cadastrada.
- O bloqueio por conta ainda pode ser provocado por terceiros que errem a senha repetidamente; avalie CAPTCHA ou controles adicionais se o produto precisar reduzir esse risco.
- A quota configurável limita quantidade de eventos e bytes de payload por usuário; ela não representa uma quota exata de bytes totais do banco (headers, índices e overhead não entram no cálculo).
- A lista de nomes de parâmetros de query mascarados cobre nomes comuns de credenciais, mas deve ser ampliada para provedores específicos utilizados pelo produto.
- Defina `INGESTION_ENCRYPTION_KEY` própria e mantenha-a estável com backup seguro. Trocar essa chave sem recriptografar os registros anteriores impede a leitura dos headers já armazenados.
- Configure `DB_PASSWORD` com segredo de produção; os valores padrão no YAML e no `.env.example` são apenas para desenvolvimento local.
- Configure limite de tamanho de requisição também no proxy de entrada, inclusive para as rotas JSON.
- O repositório ainda não inclui Dependabot nem uma verificação automatizada de vulnerabilidades de dependências.
- O access JWT permanece válido até expirar após logout ou redefinição de senha; a expiração de 15 minutos limita, mas não elimina, essa janela.
- Replay ainda não existe. Sua implementação exige proteção SSRF na camada de backend, incluindo resolução DNS, endereços privados/reservados, redirecionamentos e timeouts.

### CORS e SMTP

- Configure `APP_ENV=production` no ambiente de produção para ativar as validações de startup; em ambiente local, use `APP_ENV=local`.
- Configure `CORS_ALLOWED_ORIGINS` com origens HTTPS públicas explícitas, separadas por vírgulas e sem caminhos.
- Curingas são rejeitados; não use `*` em produção nem desenvolvimento.
- Rotas autenticadas da API permitem credenciais e o header `Authorization`; a rota pública de ingestão usa uma política separada sem credenciais e sem permitir o header `Authorization`.
- CORS não é mecanismo de autenticação; chamadas server-to-server não dependem dele. Requisições de navegador que enviem `Origin` fora de `CORS_ALLOWED_ORIGINS` recebem HTTP 403; isso é uma política intencional da API.
- O SMTP fica desativado por padrão (`MAIL_ENABLED=false`) em desenvolvimento. Em produção, a inicialização falha se o SMTP não estiver habilitado/configurado.
- Para enviar e-mails, configure `MAIL_ENABLED=true`, host, porta, usuário, senha, remetente e `PASSWORD_RESET_URL`.
- `MAIL_SMTP_STARTTLS=true` e `MAIL_SMTP_STARTTLS_REQUIRED=true` são os padrões. Quando o envio está habilitado, a conexão deve negociar STARTTLS; configure um servidor SMTP compatível. Não desative a exigência em produção.
- O link de recuperação expira conforme `PASSWORD_RESET_TOKEN_EXPIRATION` (padrão `PT30M`).
- Em produção, use HTTPS em `PASSWORD_RESET_URL` e SMTP autenticado com TLS.

---

## 9. Configuração local

### Pré-requisitos

- JDK 21.
- Git.
- MySQL 8.4 para executar a aplicação e as migrations.
- IntelliJ IDEA ou outra IDE com suporte a Maven.

O Maven Wrapper já está incluído; não é necessário instalar Maven globalmente para executar os comandos do projeto.

### Clonar o repositório

```bash
git clone https://github.com/devEduLucas/HookTrace_Backend.git
cd HookTrace_Backend
```

### Executar no Windows

```powershell
.\mvnw.cmd spring-boot:run
```

### Executar no Linux ou macOS

```bash
./mvnw spring-boot:run
```

### Executar os testes

Windows:

```powershell
.\mvnw.cmd test
```

Linux/macOS:

```bash
./mvnw test
```

### Iniciar o MySQL localmente

O repositório inclui `compose.yaml` para executar o MySQL 8.4 em container. No Windows PowerShell:

```powershell
Copy-Item .env.example .env
docker compose up -d mysql
docker compose ps
```

No Linux/macOS, use `cp .env.example .env` antes de executar os comandos do Docker Compose.

Os valores padrão de desenvolvimento do `application.yaml` correspondem aos valores do `.env.example`. Caso altere usuário, senha, porta ou URL, configure também `DB_URL`, `DB_USERNAME` e `DB_PASSWORD` nas variáveis de ambiente da execução do IntelliJ IDEA. O arquivo `.env` é lido pelo Docker Compose; o Spring Boot não o carrega automaticamente.

### Configurar o segredo JWT localmente

A aplicação exige `JWT_SECRET` com pelo menos 32 bytes. Gere um segredo forte e configure-o no ambiente da execução do IntelliJ IDEA ou no terminal.

PowerShell:

```powershell
$env:JWT_SECRET = "seu-segredo-local-com-pelo-menos-32-bytes"
```

Git Bash:

```bash
export JWT_SECRET="$(openssl rand -base64 48)"
```

`JWT_EXPIRATION` é opcional e usa duração ISO-8601; o padrão é `PT15M`. `REFRESH_TOKEN_EXPIRATION` define a validade do refresh token (padrão `PT720H`, 30 dias). `PASSWORD_RESET_TOKEN_EXPIRATION` define a validade do token de redefinição (padrão `PT30M`).

Configure `CORS_ALLOWED_ORIGINS` com origens completas e separadas por vírgulas, por exemplo `https://app.exemplo.com,https://admin.exemplo.com`. O valor não aceita curingas nem caminhos.

A URL base usada para montar os endereços públicos de captura é configurada por `APP_INGEST_BASE_URL` (`app.ingest.base-url`). O padrão local é `http://localhost:8080/api/v1/ingest`; em produção, configure a URL pública HTTPS da API.

O limite do corpo é configurado por `INGESTION_MAX_BODY_BYTES` (padrão `1048576`, ou 1 MiB). O valor deve estar entre 1 e 16777215 bytes.

Limites adicionais: `REGISTER_IP_MAX_REQUESTS` e `REGISTER_IP_WINDOW` controlam o cadastro por IP (padrões 20 e `PT1H`); `INGESTION_RATE_LIMIT_MAX_REQUESTS` e `INGESTION_RATE_LIMIT_WINDOW` controlam a ingestão por endpoint (padrões 120 e `PT1M`); `ENDPOINTS_MAX_PER_USER` controla a quantidade máxima de endpoints por conta (padrão 50). `EVENT_STORAGE_MAX_EVENTS_PER_USER` (padrão 100.000) e `EVENT_STORAGE_MAX_PAYLOAD_BYTES_PER_USER` (padrão 1 GiB) limitam eventos e bytes de payload armazenados por usuário. Ao exceder, a ingestão retorna HTTP 507. O bloqueio de rate limit inclui `Retry-After`.

Headers sensíveis e query strings originais são protegidos com AES-256-GCM. Configure `INGESTION_ENCRYPTION_KEY` e `INGESTION_QUERY_ENCRYPTION_KEY` independentes, cada uma com pelo menos 32 bytes, e mantenha backups seguros. Em produção, ambas devem ser definidas explicitamente e ser diferentes de `JWT_SECRET` e entre si. Trocar uma chave sem recriptografar os registros correspondentes impede a leitura dos dados históricos.

Os limites de login são configurados por `LOGIN_ACCOUNT_MAX_FAILURES`, `LOGIN_ACCOUNT_WINDOW`, `LOGIN_ACCOUNT_BLOCK`, `LOGIN_IP_MAX_FAILURES`, `LOGIN_IP_WINDOW` e `LOGIN_IP_BLOCK`; os limites de recuperação usam os equivalentes `PASSWORD_RESET_ACCOUNT_*` e `PASSWORD_RESET_IP_*`. As janelas e bloqueios usam duração ISO-8601. O consumo de cadastro e ingestão é serializado no MySQL por bucket HMAC; os horários e a expiração dos bloqueios são calculados com o relógio UTC do banco.

Para ativar e-mail, configure `MAIL_ENABLED=true`, `MAIL_HOST`, `MAIL_PORT`, `MAIL_USERNAME`, `MAIL_PASSWORD`, `MAIL_FROM`, `MAIL_SMTP_AUTH`, `MAIL_SMTP_STARTTLS`, `MAIL_SMTP_STARTTLS_REQUIRED` e `PASSWORD_RESET_URL`. Em produção, use HTTPS. O link contém o token no fragmento `#token=...`; o front-end lê esse valor e envia-o a `POST /api/v1/auth/password/reset`.

O `.env` é carregado pelo Docker Compose, não automaticamente pelo processo Spring Boot iniciado pela IDE.

### Estado da persistência

A conexão MySQL é configurada por `DB_URL`, `DB_USERNAME` e `DB_PASSWORD`. O Flyway executa as migrations em `src/main/resources/db/migration`, e o Hibernate está configurado com `ddl-auto: validate`: o schema deve ser criado pelas migrations, não automaticamente pelo Hibernate.

A migration `V1__create_core_tables.sql` cria as tabelas centrais; `V2__add_auth_security_tables.sql` adiciona as estruturas de autenticação; `V3__prepare_webhook_event_ingestion.sql` prepara a query original e o ciphertext de headers sensíveis; `V4__complete_replay_and_reporting.sql` adiciona truncamento de resposta e índices; e `V5__encrypt_webhook_query_strings.sql` armazena a query original em ciphertext e mantém uma tabela de controle do backfill legado. Os domínios de usuário, endpoint, ingestão, consulta, Replay e Dashboard estão implementados.

A limpeza de autenticação roda diariamente às 03:17 UTC. A retenção de eventos roda às 04:17 UTC e remove eventos mais antigos que `EVENT_RETENTION_DAYS` (padrão 90), em lotes de até 100.000 eventos por execução; tentativas associadas são removidas pela FK `ON DELETE CASCADE`. O Actuator expõe `hooktrace.retention.expired.events.pending` (backlog) e `hooktrace.retention.expired.events.deleted` (total removido), para monitoramento e alertas operacionais. Defina `EVENT_RETENTION_DAYS=0` para desativar a limpeza. Buckets de rate limit inativos há mais de sete dias também são removidos.

---

## 10. Estrutura atual do repositório

A estrutura atual após a fundação é:

```text
HookTrace_Backend/
├── .github/workflows/backend-ci.yml
├── docs/API.md
├── .mvn/wrapper/
├── src/
│   ├── main/
│   │   ├── java/com/hooktrace/
│   │   │   ├── common/
│   │   │   │   ├── api/ApiErrorResponse.java
│   │   │   │   ├── security/OutboundUrlPolicy.java
│   │   │   │   └── exception/
│   │   │   │       ├── GlobalExceptionHandler.java
│   │   │   │       └── ResourceNotFoundException.java
│   │   │   ├── security/
│   │   │   │   ├── AuthRateLimiter.java
│   │   │   │   ├── ExpiredDataCleanup.java
│   │   │   │   ├── CorsConfig.java
│   │   │   │   ├── JwtTokenService.java
│   │   │   │   ├── RefreshToken.java
│   │   │   │   ├── RefreshTokenRepository.java
│   │   │   │   ├── RefreshTokenService.java
│   │   │   │   ├── SecurityConfig.java
│   │   │   │   └── TokenDigests.java
│   │   │   ├── endpoint/
│   │   │   │   ├── EndpointDtos.java
│   │   │   │   ├── WebhookEndpoint.java
│   │   │   │   ├── WebhookEndpointController.java
│   │   │   │   ├── WebhookEndpointRepository.java
│   │   │   │   └── WebhookEndpointService.java
│   │   │   ├── replay/
│   │   │   │   ├── ReplayController.java
│   │   │   │   ├── ReplayDtos.java
│   │   │   │   ├── ReplayEventRepository.java
│   │   │   │   ├── ReplayAttemptRepository.java
│   │   │   │   ├── ReplayHttpClient.java
│   │   │   │   └── ReplayService.java
│   │   │   ├── dashboard/
│   │   │   │   ├── DashboardController.java
│   │   │   │   ├── DashboardDtos.java
│   │   │   │   ├── DashboardRepository.java
│   │   │   │   └── DashboardService.java
│   │   │   ├── webhook/
│   │   │   │   ├── WebhookEventRetentionCleanup.java
│   │   │   │   ├── SensitiveHeaderEncryptionService.java
│   │   │   │   ├── WebhookEventController.java
│   │   │   │   ├── WebhookEventDtos.java
│   │   │   │   ├── WebhookEventRepository.java
│   │   │   │   ├── WebhookEventService.java
│   │   │   │   ├── WebhookIngestionController.java
│   │   │   │   └── WebhookIngestionService.java
│   │   │   ├── user/
│   │   │   │   ├── AuthController.java
│   │   │   │   ├── AuthDtos.java
│   │   │   │   ├── AuthService.java
│   │   │   │   ├── User.java
│   │   │   │   ├── UserRepository.java
│   │   │   │   └── passwordreset/
│   │   │   │       ├── DisabledPasswordResetEmailSender.java
│   │   │   │       ├── PasswordResetController.java
│   │   │   │       ├── PasswordResetDtos.java
│   │   │   │       ├── PasswordResetEmailSender.java
│   │   │   │       ├── PasswordResetService.java
│   │   │   │       ├── PasswordResetToken.java
│   │   │   │       ├── PasswordResetTokenRepository.java
│   │   │   │       └── SmtpPasswordResetEmailSender.java
│   │   │   └── HooktraceBackendApplication.java
│   │   └── resources/
│   │       ├── db/migration/V1__create_core_tables.sql
│   │       ├── db/migration/V2__add_auth_security_tables.sql
│   │       ├── db/migration/V3__prepare_webhook_event_ingestion.sql
│   │       ├── db/migration/V4__complete_replay_and_reporting.sql
│   │       └── application.yaml
│   └── test/
│       ├── java/com/hooktrace/
│       │   ├── AuthFlowTests.java
│       │   ├── AuthSecurityFeaturesTests.java
│       │   ├── CorsConfigurationTests.java
│       │   ├── HooktraceBackendApplicationTests.java
│       │   ├── FlywayMigrationTests.java
│       │   ├── WebhookIngestionTests.java
│       │   ├── HardeningTests.java
│       │   ├── OutboundUrlPolicyTests.java
│       │   └── ReplayDashboardTests.java
│       └── resources/application.properties
├── .env.example
├── compose.yaml
├── mvnw
├── mvnw.cmd
└── pom.xml
```

Os módulos `user`, `endpoint`, `webhook`, `replay` e `dashboard` possuem implementações funcionais. A camada `common.security` centraliza a política de URLs de saída.

---

## 11. Roadmap

### Etapa 1 — Fundação e configuração

- [x] Validar compilação e execução com Java 21.
- [x] Definir configuração por ambiente.
- [x] Configurar conexão com MySQL 8.
- [x] Configurar Flyway e primeira migration com o schema inicial.
- [x] Configurar tratamento global de erros.
- [x] Definir padrões de DTOs, validação e respostas HTTP.
- [x] Configurar pipeline de CI com MySQL 8.4 para executar build e testes.

### Etapa 2 — Usuários e segurança

- [x] Implementar cadastro e login.
- [x] Implementar hash de senha com BCrypt.
- [x] Implementar emissão e validação de JWT.
- [x] Proteger as rotas autenticadas.
- [x] Limitar tentativas de login por conta e IP.
- [x] Implementar refresh token rotativo, reutilização e revogação.
- [x] Configurar CORS por origens explícitas.
- [x] Implementar solicitação e redefinição de senha com token de uso único.
- [x] Testar isolamento entre usuários no gerenciamento de endpoints.
- [x] Testar isolamento entre usuários na consulta de eventos.
- [x] Limitar solicitações de cadastro por IP.
- [x] Reduzir a validade padrão dos access JWTs para 15 minutos.

### Etapa 3 — Endpoints

- [x] Criar e gerenciar endpoints de captura.
- [x] Gerar tokens públicos seguros e persistir somente o hash SHA-256.
- [x] Implementar ativação e desativação.
- [x] Implementar testes de autorização e propriedade.
- [x] Limitar a quantidade de endpoints por usuário.
- [x] Permitir rotação do token público sem excluir os eventos existentes.

### Etapa 4 — Ingestão

- [x] Criar rota pública de ingestão.
- [x] Receber diferentes métodos HTTP sem exigir autenticação do remetente.
- [x] Capturar headers, query string original e payload bruto.
- [x] Persistir eventos vinculados ao endpoint.
- [x] Limitar o tamanho do corpo e criptografar headers sensíveis.
- [x] Criar testes de integração para tokens inválidos, endpoints desativados, payload excessivo e persistência.
- [x] Limitar a taxa de ingestão por endpoint e responder HTTP 429 ao exceder.

### Etapa 5 — Consulta e inspeção

- [x] Listar eventos por endpoint.
- [x] Consultar detalhes de um evento.
- [x] Implementar paginação com tamanho máximo.
- [x] Garantir isolamento por proprietário nas consultas.
- [x] Adicionar filtros por método e período.
- [x] Excluir eventos próprios, mantendo o isolamento por proprietário e removendo tentativas associadas por integridade referencial.

### Etapa 6 — Replay

- [x] Implementar configuração de destino por endpoint.
- [x] Implementar validação de URL e bloqueio de endereços locais/privados.
- [x] Implementar envio HTTP sem redirects, com limites e timeouts.
- [x] Persistir cada tentativa e resposta limitada.
- [x] Expor histórico e detalhe de tentativas com isolamento por proprietário.

### Etapa 7 — Evolução e produção

- [x] Implementar dashboard agregado.
- [x] Definir e aplicar retenção de eventos e tentativas associadas.
- [x] Monitorar backlog e total removido pela retenção via Micrometer/Actuator.
- [x] Limitar quantidade de eventos e bytes de payload por usuário.
- [x] Validar requisitos críticos de configuração quando `APP_ENV=production`.
- [x] Automatizar atualização de dependências, revisão de dependências adicionadas e geração de SBOM/relatório de cobertura.
- [ ] Aplicar política de egress, segredos reais, SMTP e demais configurações no provedor de produção.
- [ ] Implementar atualização em tempo real, se necessário.
- [ ] Avaliar Redis/RabbitMQ ou Replay assíncrono somente com base em gargalos reais.

---

## 12. Instruções para IAs e colaboradores

Este README é a referência inicial de contexto e escopo para qualquer IA ou colaborador que trabalhe neste repositório.

### Antes de implementar

1. Inspecione o código, o `pom.xml`, as configurações e os testes existentes.
2. Confirme o que está realmente implementado. Roadmap e contratos planejados não são evidência de funcionalidades prontas.
3. Identifique os arquivos necessários para a tarefa e o impacto nas regras de negócio.
4. Verifique compatibilidade de dependências com Spring Boot 4.2.0 e Java 21.

### Regras de implementação

- Não alterar a branch `main` diretamente.
- Criar uma branch específica para cada tarefa ou conjunto coeso de alterações.
- Abrir Pull Request para revisão; não realizar merge sem autorização do responsável.
- Não modificar arquivos sem relação com a solicitação.
- Não fazer refatorações amplas ou mudanças extras sem justificativa.
- Preservar MySQL 8 como banco de dados planejado.
- Não trocar a versão do Java ou do Spring Boot sem necessidade técnica e autorização.
- Não adicionar Redis, RabbitMQ, WebSockets ou bibliotecas adicionais sem avaliar o estágio do projeto e justificar a inclusão.
- Não armazenar segredos no código ou em arquivos versionados.
- Manter regras de autorização e isolamento de dados no back-end.
- Proteger rigorosamente a funcionalidade de Replay contra SSRF.
- Criar ou atualizar testes para as regras alteradas.
- Executar build e testes antes de considerar a tarefa concluída.
- Atualizar a documentação quando contratos, configurações ou comportamentos mudarem.

### Relatório obrigatório ao concluir uma tarefa

Informar no PR ou na resposta:

- Objetivo da alteração.
- Arquivos modificados.
- Regras de negócio afetadas.
- Dependências adicionadas ou removidas e justificativa.
- Testes executados e resultados reais.
- Limitações ou pendências conhecidas.

**Não afirmar que testes passaram se eles não foram executados. Não afirmar que uma funcionalidade está pronta se apenas sua estrutura foi criada.**

---

## 13. Objetivo do projeto

Construir uma plataforma útil para desenvolvedores que precisam entender o comportamento de integrações HTTP, com foco em confiabilidade, segurança e facilidade de depuração.

O HookTrace deverá evoluir de uma API inicial para um serviço capaz de receber, registrar, inspecionar e reproduzir Webhooks de maneira controlada.

**HookTrace — Understand every request.**
