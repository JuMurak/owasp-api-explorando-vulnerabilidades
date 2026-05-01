# Autenticação Vulnerável - versão corrigida

Este projeto foi usado na atividade da Aula 06 de Desenvolvimento Web 3, sobre vulnerabilidades em APIs REST com base no OWASP API Security Top 10.

A proposta foi analisar o código vulnerável, testar as falhas e depois fazer correções simples no projeto.

## O que foi corrigido

### API2:2023 - Broken Authentication

No `auth-service`, o token JWT estava sendo gerado sem tempo de expiração e com um segredo fraco no código.

O que alterei:

- coloquei o segredo do JWT para vir do arquivo `.env`;
- adicionei tempo de expiração no token com `expiresIn`;
- adicionei uma validação simples para não deixar o sistema iniciar com segredo muito curto;
- a verificação do token agora também considera token expirado.

Arquivo alterado:

```txt
/auth-service/routes/auth.js
```

### API1:2023 - Broken Object Level Authorization (BOLA)

No `product-service`, qualquer usuário autenticado conseguia listar, buscar, alterar ou excluir produtos de outros usuários.

O que alterei:

- a listagem agora retorna apenas produtos do usuário logado;
- a busca por ID verifica se o produto pertence ao usuário logado;
- a criação de produto não aceita mais `userId` vindo no body;
- o `user_id` agora vem do token do usuário autenticado;
- update e delete agora verificam `id` e `user_id` juntos.

Arquivo alterado:

```txt
/product-service/routes/products.js
```

### API9:2023 - Improper Inventory Management

O projeto tinha um endpoint interno de debug exposto sem autenticação.

O que alterei:

- removi o endpoint `/internal/debug`, porque ele não deveria ficar disponível em produção;
- deixei comentário no código indicando a correção relacionada ao OWASP API9.

Arquivo alterado:

```txt
/product-service/routes/products.js
```

## Como rodar

Instalar as dependências na raiz e nos serviços:

```bash
npm install
cd auth-service
npm install
cd ../product-service
npm install
cd ../gateway
npm install
cd ..
```

Rodar o projeto:

```bash
npm start
```

Serviços usados:

```txt
Gateway: http://localhost:3000
Auth service: http://localhost:3001
Product service: http://localhost:3002
```
