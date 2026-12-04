# Identity Governance Manager (IGM)

**Versão 1.9.0-beta | Windows | PowerShell | Microsoft Graph**

Ferramenta independente para simplificar a administração de identidades e a governança de acessos no Microsoft Entra ID.

## Funcionalidades

- Gestão de catálogos, pacotes de acesso, grupos e políticas de atribuição.
- Administração de aprovadores, revisões e períodos de validade.
- Consulta de usuários: pacotes, licenças e métodos de autenticação.
- Redefinição de senha e remoção seletiva de métodos de MFA.
- Painel de segurança em modo de leitura: capacidade de MFA, funções administrativas, elegibilidade PIM, contas inativas há mais de 30 dias e contas com entrada bloqueada.
- Detalhamento dos indicadores e exportação para Excel (XLSX).

## Instalação e uso

1. Baixe e extraia os arquivos da versão.
2. Utilize Windows 10/11 e Windows PowerShell 5.1.
3. Instale Microsoft.Graph.Authentication com `Instalar-dependencia.ps1`, se necessário.
4. Abra `Abrir.cmd` e selecione o modo de conexão delegada apropriado.

Comece pelo modo de leitura. Utilize funções administrativas somente com autorização, permissões adequadas e em ambiente de testes. Consulte o [manual completo](LEIA-ME.txt).

## Segurança e limitações

Versão beta com validação prática pendente. A capacidade de MFA não comprova sua obrigatoriedade. O índice de higiene de identidade não equivale ao Microsoft Secure Score nem a uma avaliação completa de maturidade. Os relatórios de funções não abrangem todos os privilégios do Azure ou das aplicações. Proteja os registros e cópias de segurança, pois podem conter informações sensíveis.

Consulte a [política de segurança](SECURITY.md) e o [histórico de versões](CHANGELOG.md).

Projeto independente, sem vínculo com a Microsoft. Ainda não foi concedida licença de código aberto.
