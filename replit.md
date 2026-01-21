# CX-Engine

## Overview

CX-Engine is a hybrid security scanning platform designed for enterprise security auditing. The system combines a React-based web dashboard with an Express backend to manage and visualize security scans across three domains: Active Directory (AD), Web Vulnerabilities, and Malware Analysis. The architecture is designed to eventually integrate Rust for performance-critical operations and Python for AI/ML analysis, though currently the primary implementation uses TypeScript/Node.js.

## User Preferences

Preferred communication style: Simple, everyday language.

## System Architecture

### Frontend Architecture
- **Framework**: React 18 with TypeScript
- **Routing**: Wouter (lightweight router)
- **State Management**: TanStack React Query for server state
- **UI Components**: Shadcn/ui built on Radix primitives
- **Styling**: Tailwind CSS with custom cyberpunk/security theme
- **Animations**: Framer Motion for page transitions
- **Charts**: Recharts for vulnerability visualizations

### Backend Architecture
- **Runtime**: Node.js with Express
- **Language**: TypeScript (compiled with tsx)
- **API Pattern**: REST endpoints defined in `shared/routes.ts`
- **Build Tool**: Vite for frontend, esbuild for server bundling

### Data Storage
- **Database**: PostgreSQL (required via DATABASE_URL environment variable)
- **ORM**: Drizzle ORM with Zod schema validation
- **Schema Location**: `shared/schema.ts` defines scans and vulnerabilities tables
- **Migrations**: Drizzle Kit with `npm run db:push`

### API Structure
The API contract is defined in `shared/routes.ts` with typed endpoints:
- `GET /api/scans` - List all scans
- `GET /api/scans/:id` - Get scan details with vulnerabilities
- `POST /api/scans` - Create new scan
- `PATCH /api/scans/:id` - Update scan status

### Project Structure
```
├── client/           # React frontend
│   └── src/
│       ├── components/   # UI components
│       ├── hooks/        # React Query hooks
│       ├── pages/        # Route pages
│       └── lib/          # Utilities
├── server/           # Express backend
│   ├── routes.ts     # API endpoints
│   ├── storage.ts    # Database operations
│   └── db.ts         # Database connection
├── shared/           # Shared types and schemas
│   ├── schema.ts     # Drizzle table definitions
│   └── routes.ts     # API contract
└── cx-engine/        # Future Rust/Python components
    └── python/       # Python FastAPI scaffold
```

## External Dependencies

### Database
- **PostgreSQL**: Primary data store, connection via `DATABASE_URL` environment variable
- **Drizzle ORM**: Database toolkit with type-safe queries

### Frontend Libraries
- **Radix UI**: Accessible component primitives (dialog, dropdown, tabs, etc.)
- **TanStack Query**: Data fetching and caching
- **Recharts**: Data visualization
- **Framer Motion**: Animation library

### Backend Libraries
- **Express**: HTTP server framework
- **Zod**: Runtime schema validation
- **connect-pg-simple**: PostgreSQL session store

### Development Tools
- **Vite**: Frontend dev server and bundler
- **tsx**: TypeScript execution for server
- **Drizzle Kit**: Database migrations

### CLI Tool
- **Commander**: Command-line interface for running scans
- **Axios**: HTTP client for CLI-to-server communication