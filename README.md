# Password Manager

Um gerenciador de senhas com interface CLI e Web.

## Estrutura do Projeto

```
/
├── backend/              # Backend do projeto
│   ├── cmd/             # Comandos executáveis
│   │   └── cli/         # Interface de linha de comando
│   ├── internal/        # Lógica de negócios
│   │   ├── password/    # Gerenciamento de senhas
│   │   └── storage/     # Armazenamento
│   └── api/             # API REST para a UI
├── frontend/            # Interface web (Next.js)
│   ├── src/
│   │   ├── app/        # Páginas e rotas
│   │   ├── components/ # Componentes React
│   │   └── styles/     # Estilos
│   └── public/         # Arquivos estáticos
└── shared/             # Código compartilhado
```

## Como Executar

### Backend (CLI)

```bash
cd backend
npm install
npm start
```

### Frontend (Web)

```bash
cd frontend
npm install
npm run dev
```

A aplicação web estará disponível em `http://localhost:3000`

## Funcionalidades

- Gerenciamento de senhas via CLI
- Interface web moderna
- Armazenamento seguro
- Sincronização entre CLI e Web

## Features

- 🔐 Secure password storage with encryption
- 🔑 Master password protection
- 🔄 Cloud synchronization via Supabase
- 👤 User authentication
- 🎲 Password generation
- 📝 CRUD operations for passwords

## Prerequisites

- Node.js (v14 or higher)
- npm (v6 or higher)
- Supabase account and project

## Installation

1. Clone the repository:

```bash
git clone
```
