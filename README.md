# Identity Governance Manager (IGM)

**v1.9.0-beta | Windows Desktop | PowerShell | Microsoft Graph**

Independent desktop tool for Microsoft Entra ID administration and identity governance.

## Features

- Access catalogs, packages, groups and assignment policies.
- Manage approvers, reviews and expiration settings.
- User profile: packages, licenses and authentication methods.
- Password reset and selective MFA method removal.
- Read-only security dashboard: MFA readiness, directory roles, PIM eligibility, inactive users and blocked accounts.
- Drill-down reports and XLSX export.

## Getting started

1. Download the source and extract it locally.
2. Use Windows 10/11 and Windows PowerShell 5.1.
3. Install Microsoft.Graph.Authentication using Instalar-dependencia.ps1 if needed.
4. Open Abrir.cmd and select the appropriate delegated connection mode.

Start in read-only mode. Use administrative operations only with approved permissions and in a test tenant. See [the full Portuguese manual](LEIA-ME.txt).

## Português

Ferramenta desktop independente para simplificar a administração de identidades e governança de acessos no Microsoft Entra ID. Inclui gestão de catálogos, pacotes, políticas e aprovadores; consulta 360° de usuários; licenças, senha e métodos MFA; indicadores clicáveis e exportação XLSX. O dashboard identifica contas inativas há mais de 30 dias e contas com entrada bloqueada.

Para instalar, extraia os arquivos, execute Instalar-dependencia.ps1 se necessário e abra Abrir.cmd. Consulte [LEIA-ME.txt](LEIA-ME.txt) para instruções, permissões e limitações.

## Beta status / Segurança

Not yet validated in a Windows test tenant by the development environment. Pilot validation is pending. MFA readiness is not enforcement; the hygiene index is not Microsoft Secure Score or a complete maturity assessment. Role reports do not cover every Azure or application privilege. Logs and backups may contain sensitive data.

See [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md). Independent project, not affiliated with Microsoft. No open-source license has been granted yet.
