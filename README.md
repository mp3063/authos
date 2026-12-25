# AuthOS

<p align="center">
  <strong>Enterprise Authentication Service</strong><br>
  An Auth0/Okta alternative built with Laravel 13 and Filament 5
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Status-In%20Development-yellow" alt="In Development">
  <img src="https://img.shields.io/badge/PHP-8.4-blue" alt="PHP 8.4">
  <img src="https://img.shields.io/badge/Laravel-13-red" alt="Laravel 13">
  <img src="https://img.shields.io/badge/Filament-5-orange" alt="Filament 5">
  <img src="https://img.shields.io/badge/Tests-3300+-green" alt="3300+ Tests">
  <img src="https://img.shields.io/badge/Suite-passing-brightgreen" alt="Test suite passing">
  <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License">
</p>

---

> **:warning: NOT PRODUCTION READY**: This application is currently **in active development** and should **not be used in production environments**. Core features are functional and the full test suite (3,300+ tests) passes. See the [Testing](#testing) section for details.

---

## Overview

AuthOS is an authentication and authorization service that provides:

- **OAuth 2.0 + PKCE** - Full RFC 6749 compliant authorization server
- **OpenID Connect** - Identity layer with discovery and JWKS endpoints
- **SAML 2.0** - Enterprise SSO with mandatory XML signature validation (IdP- and SP-initiated, single logout)
- **Multi-Factor Authentication** - TOTP with single-use recovery codes
- **Social Login** - Google, GitHub, Facebook, Twitter, LinkedIn
- **LDAP/Active Directory** - Enterprise directory integration
- **Multi-Tenant** - Organization-based isolation with custom branding
- **Webhooks** - 44 event types with retry logic and signatures

## Features

### Authentication
- Password-based authentication with progressive lockout
- Password policy per organization (`password_policy`: minimum and maximum length) on top of a standard rule of 8 characters, upper and lower case, a number, a symbol and a breach check
- Password reset through the admin panel's signed reset page, or a client's own page (`PASSWORD_RESET_URL`) for users without panel access; a completed reset revokes the user's tokens and ends their SSO sessions
- Multi-factor authentication (TOTP); an organization's `require_mfa` is enforced on API, social, SSO and panel sign-in, and members without MFA can only enroll, using a setup-only token (scope `mfa.setup`, 15 minutes)
- Sign-up by invitation, or by the sign-up link of an organization that switched `allow_registration` on (off by default); no page lists the organizations. The form and the social buttons on `/admin/register` create the account, and both ask for the terms of service
- Social authentication (5 providers)
- Single Sign-On (OIDC, SAML 2.0)
- LDAP/Active Directory integration
- Session management with device tracking
- Idle timeout per organization (`session_timeout`, in seconds) for the panel and the hosted login

### Authorization
- OAuth 2.0 authorization server (authorization code, client credentials, password, refresh token); the password grant refuses users who require MFA or have no access to the application
- PKCE support (S256 + plain)
- Refresh token rotation and token revocation
- Scope-based permissions
- Role-based access control (RBAC): super admins define roles, permissions and custom roles; organization owners and admins assign roles of their own organization, never to themselves and never carrying permissions they don't hold
- Every organization gets the default roles on creation (Organization Owner, Organization Admin, Organization Member, Application Manager, User Manager, Auditor, User); super admins can start a new role from any default role's permissions as a template

### Enterprise Features
- Multi-tenant organizations
- Custom branding (logo, colors, CSS)
- Custom domains with DNS verification
- Webhook integrations (44 event types)
- Audit log exports (stored privately, downloadable only through the authorized API)
- Compliance reporting (SOC 2, ISO 27001, GDPR), including scheduled reports
- Bulk user import/export (CSV, Excel, JSON)
- Migration tools (Auth0, Okta)

### Security
- OWASP Top 10 (2021) compliant
- Intrusion detection on failed sign-ins (brute force, credential stuffing)
- Progressive account lockout
- Automatic IP blocking
- Enhanced security headers (CSP, HSTS, Permissions-Policy)
- Comprehensive audit trail

## Quick Start

### Requirements

- PHP 8.4+
- Composer 2.x
- PostgreSQL (recommended) or MySQL
- Node.js & npm
- [Laravel Herd](https://herd.laravel.com/) (recommended)

### Installation

```bash
# Clone the repository
git clone https://github.com/mp3063/authos.git
cd authos

# Install dependencies
composer install
npm install

# Configure environment
cp .env.example .env
php artisan key:generate

# Set up database
php artisan migrate --seed
php artisan passport:keys
php artisan passport:install

# Build frontend assets
npm run build
```

### Using Laravel Herd (Recommended)

```bash
# Link the project
herd link authos

# Start services
herd start

# Access the application
open http://authos.test
```

### Default Credentials

- **Admin Panel**: http://authos.test/admin
  - Email: `admin@authservice.com`
  - Password: `password`

- **API Base URL**: http://authos.test/api/v1
- **API Docs (Swagger UI)**: http://authos.test/docs

## Technology Stack

| Component | Technology |
|-----------|------------|
| Backend | PHP 8.4, Laravel 13 |
| Admin Panel | Filament 5, Livewire 4 |
| OAuth Server | Laravel Passport 13 |
| Social Auth | Laravel Socialite 5 |
| RBAC | Spatie Laravel Permission 8 (organization teams) |
| SAML Signatures | robrichards/xmlseclibs 3 |
| Database | PostgreSQL |
| Cache | Redis / Database |
| Testing | PHPUnit 13 + ParaTest |
| Frontend | Tailwind CSS 4, Vite 8 |

## API Documentation

The interactive reference at **http://authos.test/docs** (Swagger UI) covers every endpoint, with request bodies taken from the validation rules. The spec is [public/docs/openapi.yaml](public/docs/openapi.yaml) and a Postman collection is [public/docs/postman-collection.json](public/docs/postman-collection.json).

### OAuth 2.0 Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /oauth/authorize` | Authorization endpoint |
| `POST /oauth/token` | Token endpoint |
| `POST /oauth/token/refresh` | Refresh tokens |
| `POST /api/v1/auth/revoke` | Revoke tokens |

### OpenID Connect Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /api/.well-known/openid-configuration` | OIDC Discovery |
| `GET /api/v1/oauth/jwks` | JSON Web Key Set |
| `GET /api/v1/oauth/userinfo` | UserInfo |

### REST API

AuthOS provides 220+ API endpoints under `/api/v1` across these categories:

- **Authentication** - Login, register, MFA, social auth. Login, register, social, SSO and password reset answer a user who requires MFA with 202 `mfa_required` and a `challenge_token`, or with 403 `mfa_setup_required` and a setup-only `setup_token` when the organization requires MFA and the member has none
- **Users** - CRUD, sessions, roles, applications
- **Organizations** - Multi-tenant management
- **Applications** - OAuth client management
- **Profile** - User settings and preferences
- **Webhooks** - Event subscriptions
- **SSO** - OIDC/SAML flows, sessions, SSO configurations, SAML certificates
- **Enterprise** - LDAP, branding, domains, audit, compliance

See the [Swagger UI](http://authos.test/docs) for every endpoint, and [docs/api/](docs/api/) for integration guides.

## Admin Panel

The Filament-powered admin panel provides:

### Resources (27)
- Users, Organizations, Organization Branding, Invitations
- Applications, Application Groups
- Roles, Custom Roles, Permissions
- SSO Configurations, SSO Sessions, LDAP Configurations, Social Accounts, Custom Domains
- Authentication Logs, Failed Login Attempts (read-only; exports go through Audit Exports)
- Security Incidents, Account Lockouts, IP Blocklist
- Webhooks, Webhook Events, Webhook Deliveries
- Audit Exports, Compliance Reports, Scheduled Compliance Reports
- Bulk Import Jobs, Migration Jobs

### Dashboard Widgets (13)
- System Health, Real-Time Metrics
- Auth Stats Overview, Login Activity Chart, User Activity
- OAuth Flow Monitor, Application Access Matrix
- Security Monitoring, Error Trends
- Webhook Activity Chart, Recent Authentication Logs
- Pending Invitations, Organization Overview

## Testing

AuthOS has **3,300+ tests** in ~220 test files (unit, feature and integration). The full suite passes; a handful of tests are skipped or marked incomplete. Tests run against in-memory SQLite and in parallel via ParaTest.

```bash
# Run all tests (parallel, with timeout protection)
./run-tests.sh

# Run a directory or a single file
herd php artisan test tests/Integration/SSO/
herd php artisan test tests/Integration/Security/IntrusionDetectionTest.php

# Run with coverage
herd composer test:coverage
```

### Integration Test Categories

| Directory | Covers |
|-----------|--------|
| `Auth/` | Password reset across the API and the admin panel |
| `Security/` | Intrusion detection, progressive lockout, IP blocking, security headers, tenant boundaries |
| `SSO/` | OIDC and SAML flows, signature validation, single logout, SAML certificates, SSO configuration management |
| `OAuth/` | Authorization code + PKCE, client credentials, password grant, token refresh/management, OIDC |
| `Users/`, `Organizations/`, `Applications/` | CRUD, roles, invitations, user–application access, analytics and exports |
| `Profile/` | Profile, MFA (TOTP, recovery codes), social accounts |
| `Enterprise/` | LDAP, branding, domain verification, audit export, compliance reports |
| `Webhooks/`, `Jobs/`, `BulkOperations/` | Webhook delivery/retry, background jobs, bulk import/export |
| `Cache/`, `Monitoring/`, `Models/`, `Events/` | Caching, health/metrics, model lifecycle, event listener registration |
| `Services/` | Authentication logging, cache warming, domain verification, MFA code verification |
| `EndToEnd/` | Complete user journeys across auth, SSO, MFA, OAuth and the admin panel |

## Configuration

### Environment Variables

```bash
# Application
APP_NAME=AuthOS
APP_URL=http://authos.test

# REQUIRED behind a proxy or load balancer: its addresses, comma-separated (IP or CIDR). Without it
# https is not seen, so OAuth requests are refused in production, and all visitors share the address
# of the proxy, so 20 failed sign-ins within 15 minutes block everybody
TRUSTED_PROXIES=
# Further host names to answer, comma-separated, e.g. one a health check uses. APP_URL and verified
# custom domains are always answered, everything else gets 400 (not in the local environment)
TRUSTED_HOSTS=

# Reset page for users without panel access; must call POST /api/v1/auth/password/reset
# (defaults to APP_URL/reset-password, which AuthOS itself does not serve)
PASSWORD_RESET_URL=

# Database
DB_CONNECTION=pgsql
DB_HOST=127.0.0.1
DB_DATABASE=authos
DB_USERNAME=postgres
DB_PASSWORD=secret

# OAuth (auto-generated by passport:install)
PASSPORT_PERSONAL_ACCESS_CLIENT_ID=
PASSPORT_PERSONAL_ACCESS_CLIENT_SECRET=

# Social Providers (optional)
GOOGLE_CLIENT_ID=
GOOGLE_CLIENT_SECRET=
GITHUB_CLIENT_ID=
GITHUB_CLIENT_SECRET=
# ... other providers
# Register both callbacks with each provider: /auth/social/{provider}/callback (pages)
# and /api/v1/auth/social/{provider}/callback (API). *_REDIRECT_URI may name either one.

# Security
MFA_ISSUER="${APP_NAME}"
RATE_LIMIT_API=100
RATE_LIMIT_AUTH=10
```

## Documentation

Detailed documentation is available in the [docs/](docs/) directory:

- [API Reference](docs/api/) - API documentation
- [Architecture](docs/architecture/) - System design and patterns
- [Diagrams](docs/diagrams/) - Flow and architecture diagrams
- [Guides](docs/guides/) - How-to guides and tutorials
- [Operations](docs/operations/) - Deployment and operations

## Development

### Code Quality

```bash
herd composer quality         # Code style check (Pint --test)
herd composer cs:fix          # Fix code style (Pint)
herd composer phpmd           # Mess detector (phpmd.xml ruleset)
herd composer security:check  # Dependency security audit
```

Static analysis (`composer analyse`) currently needs a `phpstan.neon` configuration before it can run.

### Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on:

- Code standards
- Testing requirements
- Pull request process
- Commit message format

## Security

If you discover a security vulnerability, please report it privately to the maintainers rather than opening a public issue.

Authorization follows one permission matrix, `ManagesOrganizationRoles::getDefaultRoles()` (seeded per organization and extended by custom roles). In the panel and the API, authorization goes through the policies or calls `User::hasOrganizationPermission()` directly (dashboard widgets, `InvitationAuthorizer`, the `roles.assign` check). `User::hasOrganizationPermission()` is the only permission resolver: Spatie's gate hook is off and super admins pass through `Gate::before` / `isSuperAdmin()`. No policy, Filament resource or API controller authorizes by role name. Scoping fails closed: a non-super-admin without an organization is denied every organization-scoped ability and sees no organization-scoped rows.

Security-relevant behavior worth knowing:

- Organization isolation is enforced by the `org.boundary` middleware and org-scoped lookups (Super Admin is unscoped); lookups authorize before revealing whether a record exists, so a caller without the ability gets 403 for unknown and foreign IDs alike, and 404 only after authorization passes
- SSO configurations (including OIDC client secrets) are encrypted at rest with `APP_KEY`; rotating the key makes rows encrypted under the old key unreadable
- Error responses never echo exception text; details go to the logs
- SAML responses and logout requests must be signed by the configured IdP certificate; unsigned or unconfigured IdPs are rejected
- SAML assertions are checked for audience, recipient, expiry, InResponseTo and replay; logout requests for IssueInstant, Destination and replay, and only end sessions of the matching application
- SSO redirect URIs must use https (plain http only for localhost in local/testing) and match the configuration's allowed domains or registered URIs
- Role assignment through the API, invitations, bulk import and the admin panel goes through the same rule: assignable roles are limited to the caller's organization and permissions
- API responses drop keys that look like secrets (`*_password`, `*_secret`, `*_private_key`, `*_api_key`)
- Disabling MFA requires the password plus a TOTP or recovery code, and is refused while the organization requires MFA
- Recovery codes are consumed atomically, so one code cannot be spent twice
- Credentials are revoked automatically when an organization switches `require_mfa` on, a user moves into such an organization, or an admin resets the MFA of a member who must have it
- Exports are written to the private disk and served only through authorized download endpoints

### Upgrading an existing installation

Run these once after deploying the current version:

```bash
herd php artisan migrate                                   # includes re-encrypting SSO configurations
herd php artisan organizations:setup-default-roles         # backfill default roles for organizations missing them
herd php artisan auth:revoke-tokens-for-mfa-setup --dry-run
herd php artisan auth:revoke-tokens-for-mfa-setup          # revoke credentials of members who must set up MFA
```

Password reset links issued before the upgrade stop working and must be requested again.

## License

AuthOS is open-source software licensed under the [MIT License](LICENSE).

---

<p align="center">
  Built with Laravel and Filament
</p>
