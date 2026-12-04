# Identity Governance Manager

![Identity Governance Manager — governança de acessos no Microsoft Entra ID](docs/assets/igm-banner.svg)

**Ferramenta para administrar acessos, consultar identidades e acompanhar indicadores de segurança do Microsoft Entra ID em uma interface para Windows.**

<p>
  <a href="https://github.com/wesleysouzaa7/identity-governance-manager/releases/tag/v1.9.0-beta"><img alt="Versão 1.9.0 beta" src="https://img.shields.io/badge/vers%C3%A3o-1.9.0--beta-225C9C?style=flat-square"></a>
  <img alt="Windows 10 e 11" src="https://img.shields.io/badge/Windows-10%20%7C%2011-225C9C?style=flat-square">
  <img alt="Windows PowerShell 5.1" src="https://img.shields.io/badge/PowerShell-5.1-225C9C?style=flat-square">
  <img alt="Microsoft Graph v1.0" src="https://img.shields.io/badge/Microsoft%20Graph-v1.0-176B63?style=flat-square">
</p>

**[Baixar a versão beta (.zip)](https://github.com/wesleysouzaa7/identity-governance-manager/releases/download/v1.9.0-beta/Identity-Governance-Manager-v1.9.zip)** · [Manual](LEIA-ME.txt) · [Histórico de versões](CHANGELOG.md) · [Política de segurança](SECURITY.md)

## Interface

Prévias ilustrativas baseadas na interface WinForms, com dados fictícios.

### Governança de acessos

![Tela de governança com um catálogo de demonstração, pacotes de acesso e grupos associados](docs/assets/igm-governanca.svg)

### Dashboard de segurança

![Painel de indicadores com exemplos de contas inativas, entrada bloqueada e cobertura de MFA](docs/assets/igm-dashboard.svg)

## O que você pode fazer

| Área | Recursos |
| --- | --- |
| **Governança de acessos** | Gerencie catálogos, pacotes de acesso, grupos e políticas de atribuição. Consulte ou edite aprovadores, revisores e prazos conforme o modo de conexão. |
| **Consulta de usuários** | Busque um usuário pelo UPN e consulte pacotes atribuídos, licenças e métodos de autenticação registrados. |
| **Administração de identidades** | Redefina senhas e remova métodos de MFA individualmente, com permissões delegadas adequadas. |
| **Painel de segurança** | Consulte capacidade e registro de MFA, funções ativas no Entra, elegibilidade no PIM, contas inativas há mais de 30 dias e contas com entrada bloqueada. Abra os detalhes dos indicadores e exporte para Excel (XLSX), mesmo sem o Excel instalado. |

## Primeiros passos

Você precisa de **Windows 10 ou 11**, **Windows PowerShell 5.1** e do módulo `Microsoft.Graph.Authentication`.

1. [Baixe o ZIP](https://github.com/wesleysouzaa7/identity-governance-manager/releases/download/v1.9.0-beta/Identity-Governance-Manager-v1.9.zip) e extraia o conteúdo em uma pasta local.
2. Se o módulo ainda não estiver instalado, abra o Windows PowerShell na pasta extraída e execute:

   ```powershell
   .\Instalar-dependencia.ps1
   ```

3. Execute `Abrir.cmd` e comece por um modo de conexão **somente leitura**, de acordo com a consulta que deseja realizar.

> [!IMPORTANT]
> **Beta em validação.** Use um tenant de laboratório para validar operações administrativas, com autorização e as permissões delegadas adequadas. Para os detalhes de cada modo de conexão, consulte o [manual](LEIA-ME.txt).

## Como interpretar o painel

- **MFA** · A capacidade de usar MFA e seu registro são indicadores distintos da exigência de MFA.
- **Inatividade** · O painel considera contas liberadas cujo último login bem-sucedido ocorreu há mais de 30 dias. Contas sem data disponível aparecem separadamente.
- **Entrada bloqueada** · O indicador corresponde a `accountEnabled=false`.
- **Privilégios e higiene** · O painel cobre um recorte de funções do Entra. O índice de higiene usa indicadores do próprio projeto. Consulte o [manual](LEIA-ME.txt) para entender seu cálculo e as diferenças em relação ao Microsoft Secure Score.

Os logs e backups locais podem conter informações corporativas. Proteja o conteúdo de `%LOCALAPPDATA%\IdentityGovernanceManager` e consulte a [política de segurança](SECURITY.md) para relatar problemas.

---

Projeto independente, sem vínculo com a Microsoft. Ainda não foi concedida licença de código aberto.
