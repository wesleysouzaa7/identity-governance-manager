$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()
$script:em='https://graph.microsoft.com/v1.0/identityGovernance/entitlementManagement'
$script:base='https://graph.microsoft.com/v1.0'
$script:mode='read'
$script:connected=$false
$script:authAdmin=$false
$script:catalogs=@(); $script:packages=@(); $script:resources=@(); $script:policies=@(); $script:groups=@()
$dir=Join-Path $env:LOCALAPPDATA 'IdentityGovernanceManager'
New-Item -ItemType Directory -Force $dir | Out-Null
function Log($message){ Add-Content -LiteralPath (Join-Path $dir 'audit.log') -Value "$(Get-Date -Format o) $(Get-MgContext | Select-Object -ExpandProperty Account -ErrorAction SilentlyContinue) $message" -Encoding UTF8 }
function GetAll($uri){ do { $r=Invoke-MgGraphRequest -Method GET -Uri $uri; foreach($v in $r.value){$v}; $uri=$r.'@odata.nextLink' }while($uri) }
function Graph($method,$uri,$body){ if($method -eq 'GET'){Invoke-MgGraphRequest -Method GET -Uri $uri}else{Invoke-MgGraphRequest -Method $method -Uri $uri -Body ($body|ConvertTo-Json -Depth 70) -ContentType 'application/json'} }
function WriteGraph($method,$uri,$body){ if($script:mode -ne 'write' -or -not (Get-MgContext)){throw 'Conecte no modo administrativo.'}; Log "START $method $uri"; try{$r=Graph $method $uri $body; Log "OK $method $uri"; $r}catch{Log "FAIL $method $uri";throw} }
function Backup($name,$data){$p=Join-Path $dir ("{0}-{1}.json" -f $name,[guid]::NewGuid()); $data|ConvertTo-Json -Depth 80|Set-Content -LiteralPath $p -Encoding UTF8; $p}
function IgmYesNo($v){if($null -eq $v){'Não informado'}elseif($v){'Sim'}else{'Não'}}
function IgmDuration($v){if(!$v){'Não informado'}else{try{$ts=[System.Xml.XmlConvert]::ToTimeSpan($v);if($ts.TotalDays -ge 1){"$($ts.TotalDays) dia(s)"}elseif($ts.TotalHours -ge 1){"$($ts.TotalHours) hora(s)"}else{"$($ts.TotalMinutes) minuto(s)"}}catch{'Prazo configurado'}}}
function IgmSubject($subject){
    if(!$subject){return 'Não definido'}
    $type=$subject.'@odata.type' -replace '#microsoft.graph.',''
    switch($type){
        'singleUser' {
            try{$u=Graph GET "$base/users/$($subject.userId)?%24select=displayName,userPrincipalName" $null;if($u.displayName){return "$($u.displayName) — $($u.userPrincipalName)"}}catch{}
            if($subject.description){return "$($subject.description) (nome cadastrado; não foi possível confirmar)"}
            return 'Usuário não identificado ou sem permissão de consulta'
        }
        'groupMembers' {
            try{$g=Graph GET "$base/groups/$($subject.groupId)?%24select=displayName" $null;if($g.displayName){return "Membros de $($g.displayName)"}}catch{}
            if($subject.description){return "Grupo: $($subject.description) (não confirmado)"}
            return 'Grupo não identificado ou sem permissão de consulta'
        }
        'requestorManager' {return "Gestor do solicitante — nível $($subject.managerLevel)"}
        'targetManager' {return "Gestor do colaborador — nível $($subject.managerLevel)"}
        'attributeRuleMembers' {return 'Colaboradores elegíveis por atributos do diretório'}
        'internalSponsors' {return 'Patrocinadores internos'}
        'externalSponsors' {return 'Patrocinadores externos'}
        default {return 'Responsável definido por outro critério'}
    }
}
function IgmSubjects($items){$names=@(foreach($i in $items){if($i){IgmSubject $i}});if(!$names.Count){return 'Nenhum definido'};return ($names -join "`r`n    ")}
function IgmPolicySummary($policy){
    $lines=New-Object 'System.Collections.Generic.List[string]'
    $lines.Add("POLÍTICA: $($policy.displayName)")
    $lines.Add("Tipo: $(if($policy.automaticRequestSettings){'Atribuição automática'}else{'Solicitação de acesso'})")
    $scope=switch($policy.allowedTargetScope){'allMemberUsers'{'Todos os usuários internos'};'allDirectoryUsers'{'Todos os usuários do diretório'};'specificDirectoryUsers'{'Usuários ou grupos específicos'};'notSpecified'{'Atribuição administrativa / não especificado'};'allExternalUsers'{'Usuários externos'};default{'Escopo específico configurado'}}
    $lines.Add("Público elegível: $scope")
    if($policy.specificAllowedTargets){$lines.Add("Destinatários:`r`n    $(IgmSubjects $policy.specificAllowedTargets)")}
    if($policy.automaticRequestSettings){
        $lines.Add("Atribuição automática: $(IgmYesNo $policy.automaticRequestSettings.requestAccessForAllowedTargets)")
        $lines.Add("Remoção ao sair dos critérios: $(IgmYesNo $policy.automaticRequestSettings.removeAccessWhenTargetLeavesAllowedTargets)")
        foreach($target in $policy.specificAllowedTargets){
            if($target.membershipRule){
                # Recognize simple attribute conditions; do not imply that the list reproduces Boolean logic.
                $lines.Add('Critérios identificados na regra (consulte o administrador para combinações complexas):')
                $matchesFound=[regex]::Matches($target.membershipRule,'user\.(department|jobTitle|accountEnabled|userType|userPrincipalName)\s+(-eq|-contains|-startsWith|-notContains|-notEndsWith|-ne)\s+("([^"]*)"|true|false)','IgnoreCase')
                foreach($mt in $matchesFound){
                    $attribute=switch($mt.Groups[1].Value.ToLower()){'department'{'Departamento'};'jobtitle'{'Cargo'};'accountenabled'{'Conta ativa'};'usertype'{'Tipo de usuário'};'userprincipalname'{'Login'}}
                    $op=switch($mt.Groups[2].Value.ToLower()){'-eq'{'igual a'};'-ne'{'diferente de'};'-contains'{'contém'};'-startswith'{'começa com'};'-notcontains'{'não contém'};'-notendswith'{'não termina com'}}
                    $v=$mt.Groups[3].Value.Trim('"');if($v -eq 'true'){$v='Sim'}elseif($v -eq 'false'){$v='Não'}
                    $lines.Add("    $attribute $op $v")
                }
                if(!$matchesFound.Count){$lines.Add('    Regra avançada configurada.')}
            }
        }
    }
    $lines.Add('');$lines.Add('SOLICITAÇÃO E APROVAÇÃO')
    $lines.Add("Solicitação pelo próprio usuário: $(IgmYesNo $policy.requestorSettings.enableTargetsToSelfAddAccess)")
    $lines.Add("Solicitação em nome de terceiros: $(IgmYesNo $policy.requestorSettings.enableOnBehalfRequestorsToAddAccess)")
    if($policy.requestorSettings.onBehalfRequestors){$lines.Add("Quem pode solicitar por terceiros:`r`n    $(IgmSubjects $policy.requestorSettings.onBehalfRequestors)")}
    $lines.Add("Justificativa obrigatória: $(IgmYesNo $policy.requestApprovalSettings.isRequestorJustificationRequired)")
    $lines.Add("Aprovação obrigatória: $(IgmYesNo $policy.requestApprovalSettings.isApprovalRequiredForAdd)")
    $lines.Add("Aprovação de renovação/atualização: $(IgmYesNo $policy.requestApprovalSettings.isApprovalRequiredForUpdate)")
    $i=0;foreach($stage in $policy.requestApprovalSettings.stages){
        $i++;$lines.Add('');$lines.Add("${i}ª ETAPA DE APROVAÇÃO")
        $lines.Add("Aprovadores:`r`n    $(IgmSubjects $stage.primaryApprovers)")
        $lines.Add("Aprovadores substitutos:`r`n    $(IgmSubjects $stage.fallbackPrimaryApprovers)")
        $lines.Add("Prazo para resposta: $(IgmDuration $stage.durationBeforeAutomaticDenial)")
        $lines.Add("Justificativa do aprovador: $(IgmYesNo $stage.isApproverJustificationRequired)")
        $lines.Add("Escalonamento: $(IgmYesNo $stage.isEscalationEnabled)")
        if($stage.isEscalationEnabled){$lines.Add("Escalonar após: $(IgmDuration $stage.durationBeforeEscalation)");$lines.Add("Responsáveis:`r`n    $(IgmSubjects $stage.escalationApprovers)");$lines.Add("Substitutos:`r`n    $(IgmSubjects $stage.fallbackEscalationApprovers)")}
    }
    $lines.Add('');$lines.Add('VALIDADE E REVISÃO')
    $expiry=switch($policy.expiration.type){'noExpiration'{'Sem expiração'};'afterDuration'{IgmDuration $policy.expiration.duration};'afterDateTime'{"Até $($policy.expiration.endDateTime)"};default{'Não informado'}}
    $lines.Add("Validade: $expiry")
    $review=$policy.reviewSettings;$lines.Add("Revisão de acesso: $(IgmYesNo $review.isEnabled)")
    if($review.isEnabled){
        $lines.Add("Revisores:`r`n    $(IgmSubjects $review.primaryReviewers)")
        $lines.Add("Revisores substitutos:`r`n    $(IgmSubjects $review.fallbackReviewers)")
        $lines.Add("Autorrevisão: $(IgmYesNo $review.isSelfReview)")
        $pattern=$review.schedule.recurrence.pattern
        $period=switch($pattern.type){'absoluteMonthly'{"A cada $($pattern.interval) mês(es)"};'relativeMonthly'{"A cada $($pattern.interval) mês(es)"};'weekly'{"A cada $($pattern.interval) semana(s)"};'daily'{"A cada $($pattern.interval) dia(s)"};default{'Periodicidade configurada'}}
        $lines.Add("Frequência: $period");$lines.Add("Prazo para revisão: $(IgmDuration $review.schedule.expiration.duration)")
        $lines.Add("Justificativa do revisor: $(IgmYesNo $review.isReviewerJustificationRequired)")
        $outcome=switch($review.expirationBehavior){'keepAccess'{'Manter acesso'};'removeAccess'{'Remover acesso'};'acceptAccessRecommendation'{'Aplicar recomendação'};default{'Não informado'}}
        $lines.Add("Sem resposta na revisão: $outcome")
    }
    $lines.Add('');$lines.Add('AUTOMAÇÕES')
    if($policy.customExtensionStageSettings){foreach($ex in $policy.customExtensionStageSettings){$eventName=switch($ex.stage){'assignmentRequestGranted'{'Na concessão do acesso'};'assignmentRequestCreated'{'Na solicitação'};'assignmentRequestRemoved'{'Na remoção'};default{'Evento configurado'}};$lines.Add("$($ex.customExtension.displayName) — $eventName")}}else{$lines.Add('Nenhuma automação vinculada.')}
    return ($lines -join "`r`n")
}
function IgmDialog($title,$text,$confirm=$false){
    $w=New-Object Windows.Forms.Form;$w.Text=$title;$w.Size='850,680';$w.MinimumSize='620,440';$w.StartPosition='CenterParent';$w.Font=New-Object Drawing.Font('Segoe UI',11);$w.BackColor=[Drawing.Color]::White
    $layout=New-Object Windows.Forms.TableLayoutPanel;$layout.Dock='Fill';$layout.RowCount=3;$layout.ColumnCount=1;$layout.Padding='18,14,18,14'
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',62)));[void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));[void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',58)));$w.Controls.Add($layout)
    $h=New-Object Windows.Forms.Label;$h.Text=$title;$h.Dock='Fill';$h.Font=New-Object Drawing.Font('Segoe UI',16,[Drawing.FontStyle]::Bold);$h.ForeColor=[Drawing.Color]::FromArgb(24,44,68);$layout.Controls.Add($h,0,0)
    $t=New-Object Windows.Forms.RichTextBox;$t.ReadOnly=$true;$t.Dock='Fill';$t.BorderStyle='None';$t.BackColor=[Drawing.Color]::White;$t.ForeColor=[Drawing.Color]::FromArgb(24,44,68);$t.Text=$text;$layout.Controls.Add($t,0,1)
    $boldFont=New-Object Drawing.Font('Segoe UI',12,[Drawing.FontStyle]::Bold)
    foreach($match in [regex]::Matches($t.Text,'(?m)^(POLÍTICA:.*|SOLICITAÇÃO E APROVAÇÃO|[0-9]+ª ETAPA DE APROVAÇÃO|VALIDADE E REVISÃO|AUTOMAÇÕES|ANTES|DEPOIS)')){$t.Select($match.Index,$match.Length);$t.SelectionFont=$boldFont;$t.SelectionColor=[Drawing.Color]::FromArgb(37,99,185)}
    $t.Select(0,0)
    $bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Fill';$bar.FlowDirection='RightToLeft';$layout.Controls.Add($bar,0,2)
    $ok=New-Object Windows.Forms.Button;$ok.Text=if($confirm){'Confirmar alteração'}else{'Fechar'};$ok.Size='180,40';$ok.BackColor=[Drawing.Color]::FromArgb(37,99,185);$ok.ForeColor=[Drawing.Color]::White;$ok.FlatStyle='Flat';$ok.DialogResult='OK';$bar.Controls.Add($ok)
    if($confirm){$cancel=New-Object Windows.Forms.Button;$cancel.Text='Cancelar';$cancel.Size='120,40';$cancel.DialogResult='Cancel';$bar.Controls.Add($cancel);$w.CancelButton=$cancel}
    $result=$w.ShowDialog();$w.Dispose();return ($result -eq 'OK')
}
function Confirm($title,$body){
    # Only display user-facing summaries, never request JSON or internal IDs.
    $text=New-Object 'System.Collections.Generic.List[string]'
    $text.Add('Revise a operação antes de continuar.');$text.Add('')
    if($body.requestApprovalSettings -or $body.automaticRequestSettings){$text.Add((IgmPolicySummary $body))}
    elseif($body.package -is [System.Collections.IDictionary]){$text.Add("Novo pacote: $($body.package.displayName)");$text.Add("Recursos a copiar: $(@($body.resources).Count)");$text.Add('O novo pacote ficará oculto. Políticas e usuários não serão copiados.');foreach($r in $body.resources){$resource=@($script:resources|Where-Object {$_.id -eq $r.role.resource.id});$text.Add("    $($resource.displayName) — $($r.role.displayName)")}}
    else{
        if($body.displayName){$text.Add("Nome: $($body.displayName)")}
        if($body.description){$text.Add("Descrição: $($body.description)")}
        if($body.ContainsKey('isHidden')){$text.Add("Visibilidade: $(if($body.isHidden){'Oculto no MyAccess'}else{'Visível no MyAccess'})")}
        if($body.user){$text.Add("Usuário: $($body.user)")}
        if($body.ticket){$text.Add("Chamado: $($body.ticket)")}
        if($body.method){$name=switch($body.method){'#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'{'Microsoft Authenticator'};'#microsoft.graph.phoneAuthenticationMethod'{'Telefone'};'#microsoft.graph.softwareOathAuthenticationMethod'{'Código OATH'};default{'Método selecionado'}};$text.Add("Método: $name")}
        if($body.resource -is [string]){$text.Add("Recurso: $($body.resource)")}
        if($body.package -is [string]){$text.Add("Pacote: $($body.package)")}
        if($body.role){$text.Add("Permissão: $($body.role.displayName)")}
    }
    return (IgmDialog $title ($text -join "`r`n") $true)
}

function Ask($title,$default=''){Add-Type -AssemblyName Microsoft.VisualBasic; [Microsoft.VisualBasic.Interaction]::InputBox($title,'Identity Governance Manager',$default)}
function Run($action){try{& $action}catch{$msg=$_.Exception.Message;if($msg -match 'HTTP|graph.microsoft.com|\{.*error|StatusCode|Invoke-MgGraphRequest'){$msg='O Microsoft Entra não permitiu concluir a operação. Confira permissões, conexão e estado do recurso.'};[Windows.Forms.MessageBox]::Show($msg,'Não foi possível concluir','OK','Error')|Out-Null}finally{if(Get-Command Update-IgmView -ErrorAction SilentlyContinue){Update-IgmView}}}
$f=New-Object Windows.Forms.Form;$f.Text='Identity Governance Manager 1.9';$f.Size='1200,790';$f.MinimumSize='1100,720';$f.AutoScaleMode='Dpi';$f.WindowState='Maximized';$f.StartPosition='CenterScreen';$f.BackColor=[Drawing.Color]::FromArgb(242,246,251);$f.Font=New-Object Drawing.Font('Segoe UI',10)
$top=New-Object Windows.Forms.FlowLayoutPanel;$top.Dock='Top';$top.Height=108;$top.Padding='10,10,10,4';$top.BackColor=[Drawing.Color]::FromArgb(20,37,61);$f.Controls.Add($top)
# bind event with closure explicitly
function AddButton($parent,$label,$action){$b=New-Object Windows.Forms.Button;$b.Text=$label;$b.AutoSize=$true;$b.Height=36;$b.Padding='7,0,7,0';$b.BackColor=[Drawing.Color]::White;$b.FlatStyle='Flat';$b.FlatAppearance.BorderColor=[Drawing.Color]::FromArgb(210,220,230);$b.ForeColor=[Drawing.Color]::FromArgb(25,49,76);$b.Margin='4,4,4,4';$b.Tag=$action;$b.Add_Click({param($sender,$eventArgs) Run $sender.Tag});$parent.Controls.Add($b)}
$status=New-Object Windows.Forms.Label;$status.Text='Desconectado';$status.Dock='Bottom';$status.Height=32;$status.Padding='10,5,0,0';$f.Controls.Add($status)
$split=New-Object Windows.Forms.SplitContainer;$split.Dock='Fill';$split.Size='1150,650';$split.SplitterDistance=350;$f.Controls.Add($split);$split.BringToFront()
$left=New-Object Windows.Forms.TableLayoutPanel;$left.Dock='Fill';$left.RowCount=4;$left.ColumnCount=1;foreach($h in @(32,160,32)){[void]$left.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',$h)))};[void]$left.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));$split.Panel1.Controls.Add($left)
function Label($s){$l=New-Object Windows.Forms.Label;$l.Text=$s;$l.Dock='Fill';$l.Font=New-Object Drawing.Font('Segoe UI',11,[Drawing.FontStyle]::Bold);$l}
$cats=New-Object Windows.Forms.ListBox;$cats.Dock='Fill';$pkgs=New-Object Windows.Forms.ListBox;$pkgs.Dock='Fill';$left.Controls.Add((Label 'CATÁLOGOS'),0,0);$left.Controls.Add($cats,0,1);$left.Controls.Add((Label 'PACOTES DE ACESSO'),0,2);$left.Controls.Add($pkgs,0,3)
$right=New-Object Windows.Forms.TableLayoutPanel;$right.Dock='Fill';$right.RowCount=3;$right.ColumnCount=1;[void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',90)));[void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));[void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',85)));$split.Panel2.Controls.Add($right)
$actions=New-Object Windows.Forms.FlowLayoutPanel;$actions.Dock='Fill';$right.Controls.Add($actions,0,0)
$tabs=New-Object Windows.Forms.TabControl;$tabs.Dock='Fill';$right.Controls.Add($tabs,0,1)
function Tab($name){$p=New-Object Windows.Forms.TabPage;$p.Text=$name;$tabs.TabPages.Add($p);$l=New-Object Windows.Forms.ListBox;$l.Dock='Fill';$l.HorizontalScrollbar=$true;$p.Controls.Add($l);$l}
$resList=Tab 'Recursos';$polList=Tab 'Políticas';$assList=Tab 'Atribuições';$catList=Tab 'Recursos do catálogo'
$bottom=New-Object Windows.Forms.FlowLayoutPanel;$bottom.Dock='Fill';$right.Controls.Add($bottom,0,2)
function Get-IgmSelectedCatalog {if($cats.SelectedIndex -lt 0){throw 'Selecione um catálogo.'};$script:catalogs[$cats.SelectedIndex]}
function Get-IgmSelectedPackage {if($pkgs.SelectedIndex -lt 0){throw 'Selecione um pacote.'};$script:packages[$pkgs.SelectedIndex]}
function RefreshCatalogs {$script:detail=$null;$script:assignments=@();$pkgs.Items.Clear();$resList.Items.Clear();$polList.Items.Clear();$assList.Items.Clear();$catList.Items.Clear();$script:catalogs=@(GetAll "$em/catalogs");$cats.Items.Clear();foreach($c in $script:catalogs){[void]$cats.Items.Add($c.displayName)}}
function RefreshPackages {$c=Get-IgmSelectedCatalog;$heading.Text=$c.displayName;$subheading.Text='Escolha um pacote na lista à esquerda.';$script:detail=$null;$script:assignments=@();$script:packages=@(GetAll "$em/accessPackages?%24expand=catalog"|Where-Object {$_.catalog.id -eq $c.id -or $_.catalogId -eq $c.id});$pkgs.Items.Clear();foreach($p in $script:packages){[void]$pkgs.Items.Add("$($p.displayName) $(if($p.isHidden){'[oculto]'})")};$script:resources=@(GetAll "$em/catalogs/$($c.id)/resources?%24expand=roles,scopes");$catList.Items.Clear();foreach($r in $script:resources){[void]$catList.Items.Add("$($r.displayName) | $($r.originSystem)")};$resList.Items.Clear();$polList.Items.Clear();$assList.Items.Clear()}
function Details {$script:detail=$null;$script:assignments=@();$resList.Items.Clear();$polList.Items.Clear();$assList.Items.Clear();$p=Get-IgmSelectedPackage;$id=$p.id;$heading.Text=$p.displayName;$subheading.Text='Pacote selecionado  |  '+$(if($p.isHidden){'Oculto no MyAccess'}else{'Visível no MyAccess'});$script:detail=Graph GET "$em/accessPackages/${id}?%24expand=resourceRoleScopes(%24expand=role,scope),assignmentPolicies" $null;$resList.Items.Clear();foreach($r in $script:detail.resourceRoleScopes){$n=@($script:resources|Where-Object {$_.originId -eq $r.scope.originId -or @($_.scopes.id) -contains $r.scope.id});[void]$resList.Items.Add("$($n.displayName -join ', ') | $($r.role.displayName)")};$polList.Items.Clear();foreach($po in $script:detail.assignmentPolicies){[void]$polList.Items.Add("$($po.displayName)")};$assList.Items.Clear();$q=[uri]::EscapeDataString("accessPackage/id eq '$id'");$script:assignments=@(GetAll "$em/assignments?%24filter=$q&%24expand=target");foreach($a in $script:assignments){[void]$assList.Items.Add("$($a.target.displayName) | $($a.state)")}}
$cats.Add_SelectedIndexChanged({if($cats.SelectedIndex -ge 0){Run {RefreshPackages}};Update-IgmView});$pkgs.Add_SelectedIndexChanged({if($pkgs.SelectedIndex -ge 0){Run {Details}};Update-IgmView})
function Connect($write,$auth=$false,$profileMode=$false,$dashboardMode=$false){
    Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
    if(Get-MgContext){Disconnect-MgGraph|Out-Null}
    $script:connected=$false;$script:mode='read';$script:authAdmin=$false
    $cats.Items.Clear();$pkgs.Items.Clear();$resList.Items.Clear();$polList.Items.Clear();$assList.Items.Clear();$catList.Items.Clear()
    $script:catalogs=@();$script:packages=@();$script:resources=@();$script:detail=$null;$script:assignments=@()
    $status.Text='Desconectado';Update-IgmView
    if($dashboardMode){$sc=@('User.Read.All','Reports.Read.All','RoleManagement.Read.Directory','GroupMember.Read.All','AuditLog.Read.All')}
    elseif($profileMode){if($write){$sc=@('User.Read.All','Group.Read.All','EntitlementManagement.ReadWrite.All','LicenseAssignment.ReadWrite.All','UserAuthenticationMethod.ReadWrite.All')}else{$sc=@('User.Read.All','EntitlementManagement.Read.All','LicenseAssignment.Read.All','UserAuthenticationMethod.Read.All')}}
    elseif($auth){$sc=@('User.Read.All','UserAuthenticationMethod.ReadWrite.All')}
    elseif($write){$sc=@('User.Read.All','Group.Read.All','EntitlementManagement.ReadWrite.All')}
    else{$sc=@('User.Read.All','Group.Read.All','EntitlementManagement.Read.All')}
    Connect-MgGraph -Scopes $sc -ContextScope Process -NoWelcome
    $context=Get-MgContext
    if(!$context){throw 'Conexão não estabelecida.'}
    $script:mode=if($dashboardMode){'dashboard'}elseif($profileMode){if($write){'profile-write'}else{'profile-read'}}elseif($auth){'users'}elseif($write){'write'}else{'read'}
    $script:authAdmin=($auth -or ($profileMode -and $write));$script:connected=$true
    $status.Text="Conectado: $($context.Account)"
    Update-IgmView
    if($auth -or $profileMode -or $dashboardMode){ShowHome}else{RefreshCatalogs;ShowWorkspace 0}
}

AddButton $top 'Conectar leitura' {Connect $false}
AddButton $top 'Conectar administrativo' {Connect $true}
AddButton $top 'Atualizar' {RefreshCatalogs}
AddButton $top 'Desconectar' {if(Get-MgContext){Disconnect-MgGraph|Out-Null};$script:connected=$false;$script:mode='read';$script:authAdmin=$false;$cats.Items.Clear();$pkgs.Items.Clear();$resList.Items.Clear();$polList.Items.Clear();$assList.Items.Clear();$catList.Items.Clear();$status.Text='Desconectado';Update-IgmView;ShowHome}
AddButton $top 'Auditoria local' {Start-Process explorer.exe $dir}
AddButton $actions 'Novo catálogo' {$n=Ask 'Nome do catálogo';if(!$n){return};$d=Ask 'Descrição';$b=@{displayName=$n;description=$d;isExternallyVisible=$false;state='published'};if(Confirm 'Criar catálogo' $b){WriteGraph POST "$em/catalogs" $b|Out-Null;RefreshCatalogs}}
AddButton $actions 'Novo pacote' {$c=Get-IgmSelectedCatalog;$n=Ask 'Nome do pacote';if(!$n){return};$d=Ask 'Descrição';$b=@{displayName=$n;description=$d;isHidden=$true;catalog=@{id=$c.id}};if(Confirm "Criar pacote oculto em $($c.displayName)" $b){WriteGraph POST "$em/accessPackages" $b|Out-Null;RefreshPackages}}
AddButton $actions 'Editar nome' {$p=Get-IgmSelectedPackage;$n=Ask 'Novo nome' $p.displayName;if(!$n){return};$d=Ask 'Descrição' $p.description;$b=@{displayName=$n;description=$d};if(Confirm "Editar pacote $($p.displayName)" $b){Backup 'package' $p|Out-Null;WriteGraph PATCH "$em/accessPackages/$($p.id)" $b|Out-Null;RefreshPackages}}
AddButton $actions 'Publicar / ocultar' {$p=Get-IgmSelectedPackage;$b=@{isHidden=(-not $p.isHidden)};if(Confirm "Alterar visibilidade de $($p.displayName) (não revoga acessos)" $b){Backup 'package' $p|Out-Null;WriteGraph PATCH "$em/accessPackages/$($p.id)" $b|Out-Null;RefreshPackages}}
AddButton $actions 'Adicionar grupo ao catálogo' {$c=Get-IgmSelectedCatalog;$n=Ask 'Nome ou prefixo do grupo';if(!$n){return};$q=[uri]::EscapeDataString("startsWith(displayName,'$($n.Replace("'","''"))')");$g=@(GetAll "$base/groups?%24filter=$q&%24select=id,displayName");$pick=PickOne $g 'displayName' 'Selecione grupo';if(!$pick){return};$b=@{requestType='adminAdd';resource=@{originId=$pick.id;originSystem='AadGroup'};catalog=@{id=$c.id}};if(Confirm "Adicionar $($pick.displayName) ao catálogo $($c.displayName)" $b){WriteGraph POST "$em/resourceRequests" $b|Out-Null;RefreshPackages}}
function PickOne($items,$property,$title){if(!$items.Count){throw 'Nenhum resultado.'};$w=New-Object Windows.Forms.Form;$w.Text=$title;$w.Size='700,450';$l=New-Object Windows.Forms.ListBox;$l.Dock='Fill';foreach($i in $items){[void]$l.Items.Add($i[$property])};$w.Controls.Add($l);$b=New-Object Windows.Forms.Button;$b.Text='Selecionar';$b.Dock='Bottom';$b.DialogResult='OK';$w.Controls.Add($b);if($w.ShowDialog() -eq 'OK' -and $l.SelectedIndex -ge 0){$items[$l.SelectedIndex]}}
function RoleBody($r,$role,$scope){@{role=@{displayName=$role.displayName;originId=$role.originId;originSystem=$role.originSystem;resource=@{id=$r.id}};scope=@{id=$scope.id;originId=$scope.originId;originSystem=$scope.originSystem}}}
AddButton $actions 'Vincular grupo' {$p=Get-IgmSelectedPackage;$r=PickOne @($script:resources|Where-Object {$_.originSystem -eq 'AadGroup'}) 'displayName' 'Grupo do catálogo';if(!$r){return};$role=@($r.roles|Where-Object {$_.displayName -eq 'Member'});$scope=@($r.scopes|Where-Object {$_.isRootScope});if($role.Count -ne 1 -or $scope.Count -ne 1){throw 'Role/escopo ambíguo'};$b=RoleBody $r $role[0] $scope[0];if(Confirm "Vincular $($r.displayName) a $($p.displayName)" $b){Backup 'package' $script:detail|Out-Null;WriteGraph POST "$em/accessPackages/$($p.id)/resourceRoleScopes" $b|Out-Null;Details}}
AddButton $actions 'Clonar recursos' {$p=Get-IgmSelectedPackage;$c=Get-IgmSelectedCatalog;$n=Ask 'Nome do novo pacote' "$($p.displayName) - cópia";if(!$n){return};$w=New-Object Windows.Forms.Form;$w.Text='Selecione recursos para clonar';$w.Size='850,520';$l=New-Object Windows.Forms.CheckedListBox;$l.Dock='Fill';$l.CheckOnClick=$true;foreach($item in $resList.Items){[void]$l.Items.Add($item,$false)};$w.Controls.Add($l);$b=New-Object Windows.Forms.Button;$b.Text='Preparar clone';$b.Dock='Bottom';$b.DialogResult='OK';$w.Controls.Add($b);if($w.ShowDialog() -ne 'OK'){return};$plan=@(foreach($i in $l.CheckedIndices){$s=$script:detail.resourceRoleScopes[$i];$r=@($script:resources|Where-Object {@($_.scopes.id) -contains $s.scope.id});if($r.Count -ne 1){throw 'Recurso ambíguo'};RoleBody $r[0] $s.role $s.scope});$body=@{displayName=$n;description=$p.description;isHidden=$true;catalog=@{id=$c.id}};if(Confirm 'Clonar recursos — sem políticas ou usuários' @{package=$body;resources=$plan}){Backup 'source' $script:detail|Out-Null;$new=WriteGraph POST "$em/accessPackages" $body;foreach($rb in $plan){WriteGraph POST "$em/accessPackages/$($new.id)/resourceRoleScopes" $rb|Out-Null};RefreshPackages}}

function IgmBuildRule {
    $department=Ask 'Departamento exato (obrigatório)'
    if([string]::IsNullOrWhiteSpace($department)){return}
    $job=Ask 'Início do nome do cargo (obrigatório)'
    if([string]::IsNullOrWhiteSpace($job)){return}
    if($department.Contains('"') -or $job.Contains('"') -or $department.Contains([string][char]92) -or $job.Contains([string][char]92)){throw 'Use nomes de departamento e cargo sem aspas ou barras.'}
    return ('(user.department -eq "{0}") and (user.jobTitle -startsWith "{1}") and (user.accountEnabled -eq true) and (user.userType -eq "Member")' -f $department.Trim(),$job.Trim())
}

AddButton $bottom 'Nova política automática' {$p=Get-IgmSelectedPackage;$rule=IgmBuildRule;if(!$rule){return};$b=@{displayName='Atribuição automática';description='Atribuição por departamento e cargo';allowedTargetScope='specificDirectoryUsers';specificAllowedTargets=@(@{'@odata.type'='#microsoft.graph.attributeRuleMembers';description='Critérios de departamento e cargo';membershipRule=$rule});automaticRequestSettings=@{requestAccessForAllowedTargets=$true;removeAccessWhenTargetLeavesAllowedTargets=$true};expiration=@{type='noExpiration'};accessPackage=@{id=$p.id}};if(Confirm "Criar política automática em $($p.displayName): concede e revoga acessos" $b){WriteGraph POST "$em/assignmentPolicies" $b|Out-Null;Details}}
AddButton $bottom 'Exportar pacote JSON' {$p=Get-IgmSelectedPackage;$file=Backup 'package' @{package=$p;details=$script:detail;assignments=$script:assignments};[Windows.Forms.MessageBox]::Show($file,'Exportado')|Out-Null}

function IgmPickText($items,$title){
    $options=@(foreach($item in $items){@{displayName=[string]$item}})
    $selected=PickOne $options 'displayName' $title
    if($selected){return $selected.displayName}
}
function IgmPickApprover {
    $kind=IgmPickText @('Pessoa','Grupo','Gestor do solicitante','Gestor do colaborador') 'Tipo de responsável'
    if(!$kind){return}
    if($kind -eq 'Gestor do solicitante'){return @{'@odata.type'='#microsoft.graph.requestorManager';managerLevel=1}}
    if($kind -eq 'Gestor do colaborador'){return @{'@odata.type'='#microsoft.graph.targetManager';managerLevel=1}}
    $search=Ask 'Digite o início do nome ou e-mail'
    if([string]::IsNullOrWhiteSpace($search)){return}
    $escaped=$search.Trim().Replace("'","''")
    if($kind -eq 'Pessoa'){
        $q=[uri]::EscapeDataString("startsWith(displayName,'$escaped') or startsWith(userPrincipalName,'$escaped')")
        $results=@(GetAll "$base/users?%24filter=$q&%24select=id,displayName,userPrincipalName,accountEnabled,userType")
        $choices=@(foreach($u in $results){if($u.accountEnabled -eq $true){@{displayName="$($u.displayName) — $($u.userPrincipalName)";id=$u.id;name=$u.displayName}}})
        $chosen=PickOne $choices 'displayName' 'Selecione o usuário'
        if($chosen){return @{'@odata.type'='#microsoft.graph.singleUser';userId=$chosen.id;description=$chosen.name}}
    }else{
        $q=[uri]::EscapeDataString("startsWith(displayName,'$escaped')")
        $choices=@(GetAll "$base/groups?%24filter=$q&%24select=id,displayName")
        $chosen=PickOne $choices 'displayName' 'Selecione o grupo'
        if($chosen){return @{'@odata.type'='#microsoft.graph.groupMembers';groupId=$chosen.id;description=$chosen.displayName}}
    }
}
function IgmChangeSubjects($existing,$required,$reviewer=$false){
    $current=@($existing|Where-Object {$_})
    $action=IgmPickText @('Adicionar responsável','Substituir responsável','Remover responsável') 'O que deseja fazer?'
    if(!$action){return @{changed=$false}}
    $index=-1
    if($action -ne 'Adicionar responsável'){
        $choices=@(for($j=0;$j -lt $current.Count;$j++){@{displayName=(IgmSubject $current[$j]);index=$j}})
        $selected=PickOne $choices 'displayName' 'Escolha o responsável atual'
        if(!$selected){return @{changed=$false}}
        $index=$selected.index
    }
    $replacement=$null
    if($action -ne 'Remover responsável'){
        $replacement=IgmPickApprover
        if(!$replacement){return @{changed=$false}}
        if($reviewer -and $replacement.'@odata.type' -eq '#microsoft.graph.requestorManager'){throw 'Para revisão, escolha o gestor do colaborador ou outro responsável.'}
        if(($current|Where-Object {$_.'@odata.type' -eq $replacement.'@odata.type' -and $_.userId -eq $replacement.userId -and $_.groupId -eq $replacement.groupId -and $_.managerLevel -eq $replacement.managerLevel}) -and $action -eq 'Adicionar responsável'){throw 'O responsável já está cadastrado.'}
    }
    $next=@(for($j=0;$j -lt $current.Count;$j++){if($j -eq $index){if($replacement){$replacement}}else{$current[$j]}})
    if($action -eq 'Adicionar responsável'){$next+=@($replacement)}
    if($required -and !$next.Count){throw 'É necessário manter pelo menos um responsável.'}
    return @{changed=$true;values=$next}
}
function IgmDays($title,$current,$max=3650){
    $initial=''
    if($current){try{$initial=[string]([int][System.Xml.XmlConvert]::ToTimeSpan($current).TotalDays)}catch{}}
    $raw=Ask "$title (dias)" $initial
    if([string]::IsNullOrWhiteSpace($raw)){return}
    $days=0
    if(-not [int]::TryParse($raw,[ref]$days) -or $days -lt 1 -or $days -gt $max){throw "Informe um número inteiro entre 1 e $max."}
    return "P${days}D"
}
function IgmPolicyBody($p,$packageId){
    $body=@{id=$p.id;accessPackage=@{id=$packageId}}
    foreach($key in @('displayName','description','allowedTargetScope','specificAllowedTargets','expiration','requestorSettings','requestApprovalSettings','automaticRequestSettings','reviewSettings','notificationSettings','questions')){
        if($p.Contains($key)){$body[$key]=$p[$key]}
    }
    if($body.reviewSettings -and $body.reviewSettings.schedule -and $body.reviewSettings.schedule.startDateTime){
        $original=$body.reviewSettings.schedule.startDateTime
        if($original -is [datetime]){$body.reviewSettings.schedule.startDateTime=$original.ToUniversalTime().ToString('o')}
        elseif([string]$original -match '^/Date\((-?\d+)(?:[+-]\d+)?\)/$'){$body.reviewSettings.schedule.startDateTime=[DateTimeOffset]::FromUnixTimeMilliseconds([long]$Matches[1]).UtcDateTime.ToString('o')}
    }
    $body.customExtensionStageSettings=@(foreach($ext in $p.customExtensionStageSettings){if(!$ext.customExtension.id){throw 'Não foi possível preservar uma automação existente.'};@{stage=$ext.stage;customExtension=@{'@odata.type'=$ext.customExtension.'@odata.type';id=$ext.customExtension.id}}})
    return $body
}
function IgmEditPolicy {
    if($script:mode -ne 'write'){throw 'Conecte no modo Governança de acessos.'}
    $package=Get-IgmSelectedPackage
    if($polList.SelectedIndex -lt 0){throw 'Selecione a política que deseja editar.'}
    $policyId=$script:detail.assignmentPolicies[$polList.SelectedIndex].id
    $uri="$em/assignmentPolicies/${policyId}?%24expand=customExtensionStageSettings(%24expand=customExtension),questions"
    $original=Graph GET $uri $null
    $before=IgmPolicySummary $original
    $lastModified=$original.modifiedDateTime
    # Build a separate deep copy for editing and preserve original snapshot for backup.
    $draft=Graph GET $uri $null
    if($draft.modifiedDateTime -ne $lastModified){throw 'A política mudou durante a consulta. Abra novamente.'}
    if(-not $draft.Contains('questions')){throw 'Não foi possível consultar as perguntas da política com segurança. Nenhuma alteração realizada.'}
    $opts=@('Validade do acesso')
    if($draft.requestApprovalSettings.stages.Count -gt 0){$opts+=@('Aprovadores e substitutos','Escalonamento','Prazo de aprovação')}
    if($draft.reviewSettings.isEnabled){$opts+=@('Responsáveis pela revisão','Periodicidade da revisão','Prazo da revisão')}
    $choice=IgmPickText $opts 'Qual configuração deseja alterar?'
    if(!$choice){return}
    switch($choice){
        'Validade do acesso' {
            $kind=IgmPickText @('Número de dias','Sem expiração') 'Validade'
            if(!$kind){return}
            if($kind -eq 'Sem expiração'){$draft.expiration=@{type='noExpiration'}}
            else{$duration=IgmDays 'Validade do acesso' $draft.expiration.duration;if(!$duration){return};$draft.expiration=@{type='afterDuration';duration=$duration}}
        }
        {$_ -in @('Aprovadores e substitutos','Escalonamento','Prazo de aprovação')} {
            $stages=@(for($j=0;$j -lt $draft.requestApprovalSettings.stages.Count;$j++){@{displayName="Etapa $($j+1) — $(IgmSubjects $draft.requestApprovalSettings.stages[$j].primaryApprovers)";index=$j}})
            $selected=PickOne $stages 'displayName' 'Escolha a etapa de aprovação'
            if(!$selected){return}
            $stage=$draft.requestApprovalSettings.stages[$selected.index]
            if($choice -eq 'Prazo de aprovação'){
                $duration=IgmDays 'Prazo para aprovação' $stage.durationBeforeAutomaticDenial 90
                if(!$duration){return}
                if($stage.isEscalationEnabled -and $stage.durationBeforeEscalation -and [System.Xml.XmlConvert]::ToTimeSpan($duration) -le [System.Xml.XmlConvert]::ToTimeSpan($stage.durationBeforeEscalation)){throw 'O prazo de aprovação deve ser maior que o de escalonamento.'}
                $stage.durationBeforeAutomaticDenial=$duration
            }elseif($choice -eq 'Escalonamento'){
                if(!$stage.isEscalationEnabled){throw 'Esta etapa não possui escalonamento ativo. Configure-o no Entra antes de editar.'}
                $field=IgmPickText @('Responsáveis','Substitutos','Prazo de escalonamento') 'Configuração de escalonamento'
                if(!$field){return}
                if($field -eq 'Prazo de escalonamento'){
                    $duration=IgmDays 'Prazo de escalonamento' $stage.durationBeforeEscalation 90
                    if(!$duration){return}
                    if([System.Xml.XmlConvert]::ToTimeSpan($duration) -ge [System.Xml.XmlConvert]::ToTimeSpan($stage.durationBeforeAutomaticDenial)){throw 'O escalonamento deve ocorrer antes do prazo de aprovação.'}
                    $stage.durationBeforeEscalation=$duration
                }else{
                    $key=if($field -eq 'Responsáveis'){'escalationApprovers'}else{'fallbackEscalationApprovers'}
                    $changed=IgmChangeSubjects $stage[$key] ($key -eq 'escalationApprovers')
                    if(!$changed.changed){return};$stage[$key]=@($changed.values)
                }
            }else{
                $field=IgmPickText @('Aprovadores principais','Aprovadores substitutos') 'Qual lista deseja alterar?'
                if(!$field){return}
                $key=if($field -eq 'Aprovadores principais'){'primaryApprovers'}else{'fallbackPrimaryApprovers'}
                $changed=IgmChangeSubjects $stage[$key] ($key -eq 'primaryApprovers')
                if(!$changed.changed){return};$stage[$key]=@($changed.values)
            }
        }
        'Responsáveis pela revisão' {
            $field=IgmPickText @('Revisores principais','Revisores substitutos') 'Qual lista deseja alterar?'
            if(!$field){return}
            $key=if($field -eq 'Revisores principais'){'primaryReviewers'}else{'fallbackReviewers'}
            $changed=IgmChangeSubjects $draft.reviewSettings[$key] ($key -eq 'primaryReviewers' -and -not $draft.reviewSettings.isSelfReview) $true
            if(!$changed.changed){return};$draft.reviewSettings[$key]=@($changed.values)
        }
        'Periodicidade da revisão' {
            $pattern=$draft.reviewSettings.schedule.recurrence.pattern
            if($pattern.type -notin @('absoluteMonthly','relativeMonthly')){throw 'Periodicidade não mensal: ajuste no Entra para preservar a agenda específica.'}
            $period=IgmPickText @('Mensal','Trimestral','Semestral','Anual') 'Nova frequência'
            if(!$period){return}
            $pattern.interval=@{'Mensal'=1;'Trimestral'=3;'Semestral'=6;'Anual'=12}[$period]
        }
        'Prazo da revisão' {
            $duration=IgmDays 'Prazo da revisão' $draft.reviewSettings.schedule.expiration.duration 90
            if(!$duration){return};$draft.reviewSettings.schedule.expiration.duration=$duration
        }
        default{return}
    }
    $after=IgmPolicySummary $draft
    if($after -eq $before){throw 'Nenhuma alteração identificada.'}
    $preview="PACOTE: $($package.displayName)`r`nALTERAÇÃO: $choice`r`n`r`nANTES`r`n$before`r`n`r`nDEPOIS`r`n$after`r`n`r`nA mudança pode afetar novas solicitações e revisões. Não altera diretamente grupos nem atribuições."
    if(-not (IgmDialog 'Revisar alteração da política' $preview $true)){return}
    $latest=Graph GET $uri $null
    if($latest.modifiedDateTime -ne $lastModified){throw 'A política foi modificada por outro operador. Atualize e tente novamente.'}
    $body=IgmPolicyBody $draft $package.id
    Backup 'policy-before' $original|Out-Null
    WriteGraph PUT "$em/assignmentPolicies/$policyId" $body|Out-Null
    $saved=Graph GET $uri $null
    Backup 'policy-after' $saved|Out-Null
    IgmDialog 'Política atualizada — configuração retornada pelo Entra' (IgmPolicySummary $saved) $false|Out-Null
    Details
}

AddButton $bottom 'Editar política' {IgmEditPolicy}
AddButton $bottom 'Ver política JSON' {if($polList.SelectedIndex -lt 0){throw 'Selecione uma política.'};$po=$script:detail.assignmentPolicies[$polList.SelectedIndex];$full=Graph GET "$em/assignmentPolicies/$($po.id)?%24expand=customExtensionStageSettings(%24expand=customExtension)" $null;IgmDialog 'Detalhes da política' (IgmPolicySummary $full) $false|Out-Null}

AddButton $bottom 'Copiar aprovação de outro pacote' {
    $p=Get-IgmSelectedPackage
    $sourcePkg=PickOne @($script:packages) 'displayName' 'Escolha o pacote de origem'
    if(!$sourcePkg){return}
    $sourceDetail=Graph GET "$em/accessPackages/$($sourcePkg.id)?%24expand=assignmentPolicies" $null
    $sourcePolicy=PickOne @($sourceDetail.assignmentPolicies|Where-Object {$_.requestApprovalSettings.isApprovalRequiredForAdd -and -not $_.automaticRequestSettings}) 'displayName' 'Escolha a política de aprovação'
    if(!$sourcePolicy){return}
    $src=Graph GET "$em/assignmentPolicies/$($sourcePolicy.id)" $null
    if($src.automaticRequestSettings -or -not $src.requestApprovalSettings.isApprovalRequiredForAdd){throw 'Selecione uma política de aprovação manual.'}
    $review=$src.reviewSettings
    if($review -and $review.isEnabled){$review.schedule.startDateTime=(Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')}
    $b=@{displayName=$src.displayName;description=$src.description;allowedTargetScope=$src.allowedTargetScope;specificAllowedTargets=@($src.specificAllowedTargets);expiration=$src.expiration;requestorSettings=$src.requestorSettings;requestApprovalSettings=$src.requestApprovalSettings;reviewSettings=$review;notificationSettings=$src.notificationSettings;accessPackage=@{id=$p.id}}
    if(Confirm "Copiar aprovação e revisão para $($p.displayName) (sem extensões)" $b){WriteGraph POST "$em/assignmentPolicies" $b|Out-Null;Details}
}
AddButton $bottom 'Desvincular recurso' {
    $p=Get-IgmSelectedPackage
    if($resList.SelectedIndex -lt 0){throw 'Selecione um recurso na aba Recursos.'}
    $item=$script:detail.resourceRoleScopes[$resList.SelectedIndex]
    if(@($script:assignments|Where-Object {$_.state -notin @('expired','deliveryFailed')}).Count -gt 0){throw 'Pacote com atribuições existentes: alteração bloqueada. Avalie impacto no Entra.'}
    if(Confirm 'Desvincular recurso do pacote vazio' @{package=$p.displayName;roleScope=$item.id;resource=$resList.SelectedItem}){
        Backup 'package' $script:detail|Out-Null
        if($script:mode -ne 'write'){throw 'Conecte no modo administrativo.'}
        $uri="$em/accessPackages/$($p.id)/resourceRoleScopes/$($item.id)"
        Log "START DELETE $uri"
        Invoke-MgGraphRequest -Method DELETE -Uri $uri|Out-Null
        Log "OK DELETE $uri"
        Details
    }
}


function UserAdmin($initialUpn='') {
    if(-not (Get-Command Get-MgContext -ErrorAction SilentlyContinue) -or -not (Get-MgContext)){throw 'Conecte primeiro na tela inicial.'};if(-not $script:authAdmin){throw 'Selecione Administração de identidades na tela inicial e conecte novamente.'}
    $w=New-Object Windows.Forms.Form
    $w.Text='Administração de usuário | Senha e MFA'
    $w.Size='850,620';$w.StartPosition='CenterParent';$w.Font=$f.Font
    $layout=New-Object Windows.Forms.TableLayoutPanel
    $layout.Dock='Fill';$layout.ColumnCount=1;$layout.RowCount=4
    foreach($height in @(65,65)){[void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',$height)))}
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
    [void]$layout.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',95)))
    $w.Controls.Add($layout)
    $search=New-Object Windows.Forms.FlowLayoutPanel;$search.Dock='Fill';$layout.Controls.Add($search,0,0)
    $searchLabel=New-Object Windows.Forms.Label;$searchLabel.Text='E-mail / UPN';$searchLabel.AutoSize=$true;$searchLabel.Padding='0,8,0,0';$search.Controls.Add($searchLabel);$upn=New-Object Windows.Forms.TextBox;$upn.Width=430;$upn.Text=$initialUpn;$search.Controls.Add($upn)
    $info=New-Object Windows.Forms.Label;$info.Dock='Fill';$info.Text='Informe o UPN exato do usuário. Confirme identidade e chamado antes de ações administrativas.';$layout.Controls.Add($info,0,1)
    $list=New-Object Windows.Forms.ListBox;$list.Dock='Fill';$list.HorizontalScrollbar=$true;$layout.Controls.Add($list,0,2)
    $bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Fill';$layout.Controls.Add($bar,0,3)
    $ctx=@{user=$null;methods=@()};$authAllowed=$script:authAdmin
    $types=@{
        '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod'='microsoftAuthenticatorMethods'
        '#microsoft.graph.phoneAuthenticationMethod'='phoneMethods'
        '#microsoft.graph.softwareOathAuthenticationMethod'='softwareOathMethods'
    }
    $load={
        $ctx.user=$null;$ctx.methods=@();$list.Items.Clear()
        $exact=$upn.Text.Trim()
        if(!$exact -or $exact -notmatch '@'){throw 'Informe o UPN completo.'}
        $encoded=[uri]::EscapeDataString($exact)
        $u=Graph GET "$base/users/${encoded}?%24select=id,displayName,userPrincipalName,userType,accountEnabled,onPremisesSyncEnabled" $null
        if($u.userPrincipalName -ne $exact){throw 'UPN retornado diferente do informado.'}
        $methods=@(GetAll "$base/users/$($u.id)/authentication/methods")
        $ctx.user=$u;$ctx.methods=$methods
        $info.Text="$($u.displayName) | $($u.userPrincipalName) | $($u.userType) | Ativo: $($u.accountEnabled) | Sincronizado: $($u.onPremisesSyncEnabled)"
        foreach($m in $methods){
            $type=$m.'@odata.type' -replace '#microsoft.graph.',''
            $friendly=switch($type){'passwordAuthenticationMethod'{'Senha'};'microsoftAuthenticatorAuthenticationMethod'{'Microsoft Authenticator'};'phoneAuthenticationMethod'{'Telefone'};'softwareOathAuthenticationMethod'{'Código OATH'};default{$type}};$label="$friendly | $($m.displayName) | $($m.phoneType)"
            [void]$list.Items.Add($label)
        }
    }
    $load=$load.GetNewClosure()
    # Keep the dialog's state in event scope via closures.
    $searchButton=New-Object Windows.Forms.Button;$searchButton.Text='Buscar usuário';$searchButton.AutoSize=$true
    $searchButton.Tag=$load;$searchButton.Add_Click({param($sender,$eventArgs) Run $sender.Tag});$search.Controls.Add($searchButton)
    $guard={
        if(-not $authAllowed -or -not ((Get-MgContext).Scopes -contains 'UserAuthenticationMethod.ReadWrite.All')){throw 'Conecte no modo Administração de identidades.'}
        if(!$ctx.user -or $ctx.user.userPrincipalName -ne $upn.Text.Trim()){throw 'Busque novamente o usuário.'}
        if($ctx.user.userPrincipalName -eq (Get-MgContext).Account){throw 'Operação sobre a própria conta bloqueada.'}
        if($ctx.user.userType -ne 'Member'){throw 'Operação restrita a contas internas.'}
        $ticket=Ask 'Número do chamado autorizado após verificação de identidade'
        if([string]::IsNullOrWhiteSpace($ticket)){throw 'Chamado obrigatório.'}
        $ticket
    }.GetNewClosure()
    $reset={
        $ticket=& $guard
        $u=$ctx.user
        $method=@($ctx.methods|Where-Object {$_.'@odata.type' -eq '#microsoft.graph.passwordAuthenticationMethod'})
        if($method.Count -ne 1){throw 'Método de senha indisponível.'}
        if(-not (Confirm 'Redefinir senha: confirme usuário e chamado' @{user=$u.userPrincipalName;id=$u.id;ticket=$ticket;sync=$u.onPremisesSyncEnabled})){return}
        $pw=New-Object Windows.Forms.Form;$pw.Text='Nova senha temporária';$pw.Size='430,160';$pw.StartPosition='CenterParent'
        $field=New-Object Windows.Forms.TextBox;$field.Dock='Top';$field.UseSystemPasswordChar=$true;$pw.Controls.Add($field)
        $ok=New-Object Windows.Forms.Button;$ok.Text='Solicitar reset';$ok.Dock='Bottom';$ok.DialogResult='OK';$pw.Controls.Add($ok)
        try{
            if($pw.ShowDialog() -ne 'OK'){return}
            if($field.Text.Length -lt 12){throw 'Use senha temporária de pelo menos 12 caracteres, conforme política corporativa.'}
            $uri="$base/users/$($u.id)/authentication/methods/$($method[0].id)/resetPassword"
            Log "START PASSWORD_RESET user=$($u.id) ticket=$ticket"
            try{
                $response=Invoke-MgGraphRequest -Method POST -Uri $uri -Body (@{newPassword=$field.Text}|ConvertTo-Json -Compress) -ContentType 'application/json' -OutputType HttpResponseMessage
                Log "ACCEPTED PASSWORD_RESET user=$($u.id)"
                [Windows.Forms.MessageBox]::Show("Solicitação aceita pelo Graph; confirme conclusão no Entra antes de comunicar o usuário.",'Reset solicitado')|Out-Null
            }catch{Log "FAIL PASSWORD_RESET user=$($u.id)";throw 'Falha no reset. Consulte os logs de auditoria do Entra; a senha não foi registrada pelo aplicativo.'}
        }finally{$field.Clear();$pw.Dispose()}
    }
    $remove={
        $ticket=& $guard
        if($list.SelectedIndex -lt 0){throw 'Selecione um método MFA.'}
        $u=$ctx.user;$m=$ctx.methods[$list.SelectedIndex]
        $endpoint=$types[$m.'@odata.type']
        if(!$endpoint){throw 'Método não suportado para remoção neste aplicativo. Use o portal Entra.'}
        if(-not (Confirm 'Remover método MFA — risco de bloqueio. Confirme recuperação disponível.' @{user=$u.userPrincipalName;id=$u.id;method=$m.'@odata.type';methodId=$m.id;ticket=$ticket})){return}
        $uri="$base/users/$($u.id)/authentication/$endpoint/$($m.id)"
        Log "START MFA_REMOVE user=$($u.id) method=$($m.id) ticket=$ticket"
        try{Invoke-MgGraphRequest -Method DELETE -Uri $uri|Out-Null;Log "OK MFA_REMOVE user=$($u.id) method=$($m.id)"}catch{Log "FAIL MFA_REMOVE user=$($u.id)";throw}
        & $load
    }
    foreach($spec in @(@('Redefinir senha',$reset),@('Remover método MFA',$remove),@('Atualizar métodos',$load))){
        $btn=New-Object Windows.Forms.Button;$btn.Text=$spec[0];$btn.AutoSize=$true;$btn.Tag=$spec[1].GetNewClosure();$btn.Add_Click({param($sender,$eventArgs) Run $sender.Tag});$bar.Controls.Add($btn)
    }
    [void]$w.ShowDialog($f)
}

function IgmLicenseName($sku){
    $known=@{SPE_E3='Microsoft 365 E3';SPE_E5='Microsoft 365 E5';ENTERPRISEPACK='Office 365 E3';ENTERPRISEPREMIUM='Office 365 E5';SPB='Microsoft 365 Business Premium';O365_BUSINESS_PREMIUM='Microsoft 365 Business Standard';O365_BUSINESS_ESSENTIALS='Microsoft 365 Business Basic';AAD_PREMIUM='Microsoft Entra ID P1';AAD_PREMIUM_P2='Microsoft Entra ID P2';EXCHANGESTANDARD='Exchange Online Plan 1';EXCHANGEENTERPRISE='Exchange Online Plan 2';POWER_BI_PRO='Power BI Pro'}
    if($known.ContainsKey([string]$sku)){return $known[[string]$sku]}
    if($sku){return [string]$sku};return 'Licença sem nome disponível'
}
function IgmMethodLabel($m){
    $type=$m.'@odata.type' -replace '#microsoft.graph.',''
    switch($type){
        'passwordAuthenticationMethod'{'Senha'}
        'microsoftAuthenticatorAuthenticationMethod'{'Microsoft Authenticator'}
        'phoneAuthenticationMethod'{"Telefone ($($m.phoneType))"}
        'softwareOathAuthenticationMethod'{'Código OATH (aplicativo)'}
        'hardwareOathAuthenticationMethod'{'Token OATH físico'}
        'fido2AuthenticationMethod'{'Chave de segurança FIDO2 / passkey'}
        'platformCredentialAuthenticationMethod'{'Credencial de plataforma / passkey'}
        'windowsHelloForBusinessAuthenticationMethod'{'Windows Hello for Business'}
        'temporaryAccessPassAuthenticationMethod'{'Passe de acesso temporário (TAP)'}
        'emailAuthenticationMethod'{'E-mail de recuperação'}
        default{'Outro método registrado'}
    }
}
function IgmMfaCapable($m){return (($m.'@odata.type' -replace '#microsoft.graph.','') -in @('microsoftAuthenticatorAuthenticationMethod','phoneAuthenticationMethod','softwareOathAuthenticationMethod','hardwareOathAuthenticationMethod','fido2AuthenticationMethod','platformCredentialAuthenticationMethod','windowsHelloForBusinessAuthenticationMethod'))}
function IgmReadUserProfile($u){
    $id=$u.id;$q=[uri]::EscapeDataString("target/objectId eq '$id'")
    $result=@{user=$u;packages=@();licenses=@();methods=@();errors=@{}}
    try{$result.packages=@(GetAll "$em/assignments?%24filter=$q&%24expand=accessPackage,assignmentPolicy");}catch{$result.errors.packages='Não foi possível consultar os pacotes com a permissão atual.'}
    try{$result.licenses=@(GetAll "$base/users/$id/licenseDetails");}catch{$result.errors.licenses='Não foi possível consultar as licenças.'}
    try{$result.methods=@(GetAll "$base/users/$id/authentication/methods");}catch{$result.errors.methods='Não foi possível consultar os métodos de autenticação.'}
    return $result
}
function IgmAssignmentLabel($a){$state=switch($a.state){'delivered'{'Entregue'};'delivering'{'Provisionando'};'partiallyDelivered'{'Entrega parcial'};'expired'{'Expirada'};'deliveryFailed'{'Falha na entrega'};default{'Estado não identificado'}};return "$($a.accessPackage.displayName) — $state"}
function IgmUserProfile {
    if(!$script:connected -or $script:mode -notin @('profile-read','profile-write')){throw 'Conecte em Consulta completa de usuário ou Administração completa de usuário.'}
    $mail=Ask 'Informe o e-mail corporativo (UPN exato)'
    if([string]::IsNullOrWhiteSpace($mail)){return}
    $mail=$mail.Trim();$encoded=[uri]::EscapeDataString($mail)
    $u=Graph GET "$base/users/${encoded}?%24select=id,displayName,userPrincipalName,jobTitle,department,accountEnabled,userType,licenseAssignmentStates" $null
    if($u.userPrincipalName -ne $mail){throw 'Usuário diferente do informado.'}
    do{
        $profile=IgmReadUserProfile $u
        $delivered=@($profile.packages|Where-Object {$_.state -eq 'delivered'})
        $mfa=@($profile.methods|Where-Object {IgmMfaCapable $_})
        $w=New-Object Windows.Forms.Form;$w.Text='Ficha do usuário';$w.Size='940,700';$w.MinimumSize='700,520';$w.StartPosition='CenterParent';$w.Font=$f.Font;$w.BackColor=[Drawing.Color]::White
        $grid=New-Object Windows.Forms.TableLayoutPanel;$grid.Dock='Fill';$grid.ColumnCount=1;$grid.RowCount=4;$grid.Padding='16,12,16,12';foreach($h in @(50,70)){[void]$grid.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',$h)))};[void]$grid.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));[void]$grid.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',100)));$w.Controls.Add($grid)
        $nameLabel=New-Object Windows.Forms.Label;$nameLabel.Text=$u.displayName;$nameLabel.Dock='Fill';$nameLabel.Font=New-Object Drawing.Font('Segoe UI',20,[Drawing.FontStyle]::Bold);$grid.Controls.Add($nameLabel,0,0)
        $meta=New-Object Windows.Forms.Label;$meta.Dock='Fill';$meta.Text="$($u.userPrincipalName) | $($u.jobTitle) | $($u.department)`r`nConta ativa: $(IgmYesNo $u.accountEnabled)";$grid.Controls.Add($meta,0,1)
        $pages=New-Object Windows.Forms.TabControl;$pages.Dock='Fill';$grid.Controls.Add($pages,0,2)
        $sections=@(
            @{name="Pacotes ($($delivered.Count) entregues)";key='packages';rows=@(foreach($a in $profile.packages){IgmAssignmentLabel $a})},
            @{name="Licenças ($($profile.licenses.Count))";key='licenses';rows=@(foreach($l in $profile.licenses){$states=@($u.licenseAssignmentStates|Where-Object {$_.skuId -eq $l.skuId});$origin=if(!$states.Count){'Origem não informada'}elseif(@($states|Where-Object {$_.assignedByGroup}).Count){'Por grupo (pode também ser direta)'}else{'Direta'};"$(IgmLicenseName $l.skuPartNumber) — $origin"})},
            @{name="Autenticação ($($mfa.Count) métodos potenciais de MFA)";key='methods';rows=@(foreach($m in $profile.methods){IgmMethodLabel $m})}
        )
        foreach($section in $sections){
            $page=New-Object Windows.Forms.TabPage;$page.Text=if($profile.errors.ContainsKey($section.key)){"$($section.key) — indisponível"}else{$section.name};$pages.TabPages.Add($page)
            $l=New-Object Windows.Forms.ListBox;$l.Dock='Fill';$l.HorizontalScrollbar=$true;$page.Controls.Add($l)
            if($profile.errors.ContainsKey($section.key)){[void]$l.Items.Add($profile.errors[$section.key])}elseif(!$section.rows.Count){[void]$l.Items.Add('Nenhum registro encontrado.')}else{foreach($row in $section.rows){[void]$l.Items.Add($row)}}
            if($section.key -eq 'methods'){[void]$l.Items.Add('Métodos registrados não comprovam MFA habilitado ou exigido; TAP e e-mail não entram na contagem.')}
        }
        $bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Fill';$grid.Controls.Add($bar,0,3)
        $choice=@{action='close'}
        foreach($action in @('Atualizar','Atribuir pacote','Revogar pacote','Adicionar licença','Remover licença','Senha e MFA','Fechar')){
            if($script:mode -ne 'profile-write' -and $action -notin @('Atualizar','Fechar')){continue}
            $b=New-Object Windows.Forms.Button;$b.Text=$action;$b.AutoSize=$true;$b.Height=38;$b.Tag=$action
            $b.Add_Click({param($sender,$e) $choice.action=$sender.Tag;$w.DialogResult='OK';$w.Close()}.GetNewClosure());$bar.Controls.Add($b)
        }
        [void]$w.ShowDialog();$w.Dispose()
        if($choice.action -eq 'close' -or $choice.action -eq 'Fechar'){return}
        if($choice.action -eq 'Atualizar'){$u=Graph GET "$base/users/$($u.id)?%24select=id,displayName,userPrincipalName,jobTitle,department,accountEnabled,userType,licenseAssignmentStates" $null;continue}
        if($script:mode -ne 'profile-write'){throw 'Modo somente leitura.'}
        if($u.userPrincipalName -eq (Get-MgContext).Account){throw 'Alterações sobre a própria conta não são permitidas neste módulo.'}
        if($choice.action -eq 'Senha e MFA'){UserAdmin $u.userPrincipalName;continue}
        $ticket=Ask 'Número do chamado autorizado'
        if([string]::IsNullOrWhiteSpace($ticket)){continue}
        switch($choice.action){
            'Adicionar licença' {
                if($profile.errors.ContainsKey('licenses')){throw 'Consulta de licenças indisponível.'}
                $skus=@(GetAll "$base/subscribedSkus")
                $licensed=@($profile.licenses|ForEach-Object {$_.skuId})
                $choices=@(foreach($sku in $skus){if($sku.skuId -notin $licensed -and $sku.capabilityStatus -eq 'Enabled' -and $sku.prepaidUnits.enabled -gt $sku.consumedUnits){@{displayName=(IgmLicenseName $sku.skuPartNumber);skuId=$sku.skuId}}})
                $item=PickOne $choices 'displayName' 'Escolha uma licença disponível'
                if(!$item){break}
                if(IgmDialog 'Confirmar concessão de licença' "Usuário: $($u.userPrincipalName)`r`nLicença: $($item.displayName)`r`nChamado: $ticket`r`nA licença será atribuída diretamente, com os serviços padrão do produto." $true){
                    Log "START LICENSE_ADD user=$($u.id) sku=$($item.skuId) ticket=$ticket"
                    Graph POST "$base/users/$($u.id)/assignLicense" @{addLicenses=@(@{skuId=$item.skuId;disabledPlans=@()});removeLicenses=@()}|Out-Null
                    Log "OK LICENSE_ADD user=$($u.id) sku=$($item.skuId)"
                }
            }
            'Remover licença' {
                if($profile.errors.ContainsKey('licenses')){throw 'Consulta de licenças indisponível.'}
                $choices=@(foreach($lic in $profile.licenses){$states=@($u.licenseAssignmentStates|Where-Object {$_.skuId -eq $lic.skuId});if(@($states|Where-Object {-not $_.assignedByGroup}).Count -gt 0 -and @($states|Where-Object {$_.assignedByGroup}).Count -eq 0){@{displayName=(IgmLicenseName $lic.skuPartNumber);skuId=$lic.skuId}}})
                $item=PickOne $choices 'displayName' 'Escolha uma licença exclusivamente direta'
                if(!$item){break}
                if(IgmDialog 'Confirmar remoção de licença' "Usuário: $($u.userPrincipalName)`r`nLicença: $($item.displayName)`r`nChamado: $ticket`r`nA remoção pode interromper serviços e acesso a dados. Licenças por grupo não são removidas aqui." $true){
                    Log "START LICENSE_REMOVE user=$($u.id) sku=$($item.skuId) ticket=$ticket"
                    Graph POST "$base/users/$($u.id)/assignLicense" @{addLicenses=@();removeLicenses=@($item.skuId)}|Out-Null
                    Log "OK LICENSE_REMOVE user=$($u.id) sku=$($item.skuId)"
                }
            }
            'Atribuir pacote' {
                if($profile.errors.ContainsKey('packages')){throw 'Consulta de pacotes indisponível.'}
                $packages=@(GetAll "$em/accessPackages")
                $item=PickOne $packages 'displayName' 'Selecione o pacote de acesso'
                if(!$item){break}
                if(@($profile.packages|Where-Object {$_.accessPackage.id -eq $item.id -and $_.state -notin @('expired','deliveryFailed')}).Count){throw 'Já existe atribuição ativa ou em processamento.'}
                $details=Graph GET "$em/accessPackages/$($item.id)?%24expand=assignmentPolicies" $null
                $direct=@($details.assignmentPolicies|Where-Object {$_.allowedTargetScope -eq 'notSpecified' -and -not $_.automaticRequestSettings -and -not $_.requestApprovalSettings.isApprovalRequiredForAdd -and -not $_.requestorSettings.enableTargetsToSelfAddAccess})
                $policy=PickOne $direct 'displayName' 'Selecione uma política administrativa direta (sem contornar aprovações)'
                if(!$policy){break}
                if(IgmDialog 'Confirmar atribuição administrativa' "Usuário: $($u.userPrincipalName)`r`nPacote: $($item.displayName)`r`nPolítica: $($policy.displayName)`r`nChamado: $ticket" $true){
                    Log "START PACKAGE_ADD user=$($u.id) package=$($item.id) ticket=$ticket"
                    Graph POST "$em/assignmentRequests" @{requestType='adminAdd';assignment=@{targetId=$u.id;accessPackageId=$item.id;assignmentPolicyId=$policy.id}}|Out-Null
                    Log "REQUESTED PACKAGE_ADD user=$($u.id) package=$($item.id)"
                }
            }
            'Revogar pacote' {
                if($profile.errors.ContainsKey('packages')){throw 'Consulta de pacotes indisponível.'}
                $choices=@(foreach($a in $delivered){if($a.assignmentPolicy.id -and -not $a.assignmentPolicy.automaticRequestSettings){@{displayName=(IgmAssignmentLabel $a);id=$a.id;policyId=$a.assignmentPolicy.id}}})
                $item=PickOne $choices 'displayName' 'Selecione uma atribuição manual entregue'
                if(!$item){break}
                $p=Graph GET "$em/assignmentPolicies/$($item.policyId)" $null
                if($p.automaticRequestSettings){throw 'Atribuição automática: ajuste a elegibilidade na política, não revogue individualmente.'}
                if(IgmDialog 'Confirmar revogação' "Usuário: $($u.userPrincipalName)`r`nPacote: $($item.displayName)`r`nChamado: $ticket`r`nOs recursos concedidos por esta atribuição poderão ser removidos." $true){
                    Log "START PACKAGE_REMOVE user=$($u.id) assignment=$($item.id) ticket=$ticket"
                    Graph POST "$em/assignmentRequests" @{requestType='adminRemove';assignment=@{id=$item.id}}|Out-Null
                    Log "REQUESTED PACKAGE_REMOVE user=$($u.id) assignment=$($item.id)"
                }
            }
        }
        $u=Graph GET "$base/users/$($u.id)?%24select=id,displayName,userPrincipalName,jobTitle,department,accountEnabled,userType,licenseAssignmentStates" $null
    }while($true)
}


# Dashboard read-only: export real XLSX without installing Excel or embedding formulas.
function IgmExportXlsx($rows,$title){
    if(!$rows.Count){throw 'Não existem registros para exportar.'}
    $save=New-Object Windows.Forms.SaveFileDialog;$save.Filter='Excel (*.xlsx)|*.xlsx';$save.FileName="IGM-$title-$(Get-Date -Format yyyyMMdd-HHmm).xlsx"
    if($save.ShowDialog() -ne 'OK'){return}
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $temp=Join-Path ([IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString())
    [void][IO.Directory]::CreateDirectory($temp)
    try{
        foreach($folder in @('_rels','xl','xl/_rels','xl/worksheets')){[void][IO.Directory]::CreateDirectory((Join-Path $temp $folder))}
        $files=@{
          '[Content_Types].xml'='<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'
          '_rels/.rels'='<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
          'xl/workbook.xml'='<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Indicador" sheetId="1" r:id="rId1"/></sheets></workbook>'
          'xl/_rels/workbook.xml.rels'='<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'
        }
        foreach($file in $files.Keys){[IO.File]::WriteAllText((Join-Path $temp $file),$files[$file],(New-Object Text.UTF8Encoding($false)))}
        $headers=@($rows[0].PSObject.Properties.Name)
        $xmlSettings=New-Object Xml.XmlWriterSettings;$xmlSettings.Encoding=New-Object Text.UTF8Encoding($false)
        $writer=[Xml.XmlWriter]::Create((Join-Path $temp 'xl/worksheets/sheet1.xml'),$xmlSettings)
        $ns='http://schemas.openxmlformats.org/spreadsheetml/2006/main'
        try{
            $writer.WriteStartElement('worksheet',$ns);$writer.WriteStartElement('sheetData',$ns)
            $writer.WriteStartElement('row',$ns)
            foreach($h in $headers){$writer.WriteStartElement('c',$ns);$writer.WriteAttributeString('t','inlineStr');$writer.WriteStartElement('is',$ns);$writer.WriteElementString('t',$ns,[string]$h);$writer.WriteEndElement();$writer.WriteEndElement()}
            $writer.WriteEndElement()
            foreach($row in $rows){$writer.WriteStartElement('row',$ns);foreach($h in $headers){$cell=[string]$row.$h;$writer.WriteStartElement('c',$ns);$writer.WriteAttributeString('t','inlineStr');$writer.WriteStartElement('is',$ns);$writer.WriteElementString('t',$ns,($cell -replace '[\x00-\x08\x0B\x0C\x0E-\x1F]',''));$writer.WriteEndElement();$writer.WriteEndElement()};$writer.WriteEndElement()}
            $writer.WriteEndElement();$writer.WriteEndElement()
        }finally{$writer.Dispose()}
        $zipPath=Join-Path ([IO.Path]::GetTempPath()) ("IGM-"+[guid]::NewGuid()+'.xlsx')
        try{[IO.Compression.ZipFile]::CreateFromDirectory($temp,$zipPath);[IO.File]::Copy($zipPath,$save.FileName,$true)}finally{if([IO.File]::Exists($zipPath)){[IO.File]::Delete($zipPath)}}
        [Windows.Forms.MessageBox]::Show('Planilha exportada com sucesso. Proteja os dados pessoais e de segurança.','Exportação')|Out-Null
    }finally{[IO.Directory]::Delete($temp,$true)}
}
function IgmDashboardRows($rows,$caption){
    $w=New-Object Windows.Forms.Form;$w.Text=$caption;$w.Size='1080,680';$w.StartPosition='CenterParent';$w.Font=$f.Font
    $table=New-Object Windows.Forms.DataGridView;$table.Dock='Fill';$table.ReadOnly=$true;$table.AllowUserToAddRows=$false;$table.AllowUserToDeleteRows=$false;$table.AutoSizeColumnsMode='DisplayedCells';$table.SelectionMode='FullRowSelect';$table.RowHeadersVisible=$false;$table.BackgroundColor=[Drawing.Color]::White;$w.Controls.Add($table)
    if($rows.Count){$headers=@($rows[0].PSObject.Properties.Name);foreach($h in $headers){[void]$table.Columns.Add($h,$h)};foreach($r in $rows){[void]$table.Rows.Add([object[]]@(foreach($h in $headers){[string]$r.$h}))}}
    $bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Bottom';$bar.Height=55;$bar.Padding='8,5,8,5';$w.Controls.Add($bar)
    $label=New-Object Windows.Forms.Label;$label.AutoSize=$true;$label.Text="$($rows.Count) registro(s)";$label.Padding='0,8,0,0';$bar.Controls.Add($label)
    $button=New-Object Windows.Forms.Button;$button.Text='Exportar Excel (.xlsx)';$button.AutoSize=$true;$button.Height=36;$button.Enabled=($rows.Count -gt 0);$button.Tag=@{rows=$rows;caption=$caption};$button.Add_Click({param($sender,$e) Run {IgmExportXlsx $sender.Tag.rows 'indicador'}});$bar.Controls.Add($button)
    [void]$w.ShowDialog();$w.Dispose()
}
function IgmUtcDate($value){
    if(!$value){return}
    if($value -is [datetime]){return $value.ToUniversalTime()}
    if($value -is [datetimeoffset]){return $value.UtcDateTime}
    if([string]$value -match '^/Date\((-?\d+)(?:[+-]\d+)?\)/$'){return [DateTimeOffset]::FromUnixTimeMilliseconds([long]$Matches[1]).UtcDateTime}
    $parsed=[DateTimeOffset]::MinValue
    if([DateTimeOffset]::TryParse([string]$value,[ref]$parsed)){return $parsed.UtcDateTime}
}
function IgmDashboard {
    if(!$script:connected -or $script:mode -ne 'dashboard'){throw 'Conecte no modo Dashboard de segurança.'}
    $f.UseWaitCursor=$true
    try{
        $users=@(GetAll "$base/users?%24select=id,displayName,userPrincipalName,department,jobTitle,accountEnabled,userType")
        $population=@($users|Where-Object {$_.accountEnabled -eq $true -and $_.userType -eq 'Member'})
        # Read sign-in activity separately so unavailable audit permissions do not break other indicators.
        $signInError=$false;$signInMap=@{}
        try{
            foreach($entry in (GetAll "$base/users?%24select=id,signInActivity&%24top=500")){$signInMap[$entry.id]=$entry.signInActivity}
        }catch{$signInError=$true}
        $nowUtc=[datetime]::UtcNow;$cutoff=$nowUtc.AddDays(-30)
        $activityRows=@(foreach($u in $users){
            $last=IgmUtcDate $signInMap[$u.id].lastSuccessfulSignInDateTime
            $state=if($u.accountEnabled -eq $false){'Bloqueada'}elseif($u.accountEnabled -eq $true){'Liberada'}else{'Não informado'}
            [pscustomobject]@{
                Nome=$u.displayName;Email=$u.userPrincipalName;Departamento=$u.department;Cargo=$u.jobTitle;Tipo=$u.userType
                'Entrada'=$state
                'Último login bem-sucedido (UTC)'=if($last){$last.ToString('yyyy-MM-dd HH:mm:ss')}else{'Sem data disponível'}
                'Dias sem login'=if($last){[math]::Floor(($nowUtc-$last).TotalDays)}else{''}
                'Situação de atividade'=if(!$last){'Sem histórico disponível'}elseif($last -lt $cutoff){'Mais de 30 dias'}else{'Até 30 dias'}
            }
        })
        $inactive=@($activityRows|Where-Object {$_.'Entrada' -eq 'Liberada' -and $_.'Situação de atividade' -eq 'Mais de 30 dias'})
        $noHistory=@($activityRows|Where-Object {$_.'Entrada' -eq 'Liberada' -and $_.'Situação de atividade' -eq 'Sem histórico disponível'})
        $blocked=@($activityRows|Where-Object {$_.'Entrada' -eq 'Bloqueada'})
        $mapUsers=@{};foreach($u in $users){$mapUsers[$u.id]=$u}
        $reg=@{};$regError=$false
        try{foreach($r in (GetAll "$base/reports/authenticationMethods/userRegistrationDetails")){$reg[$r.id]=$r}}catch{$regError=$true}
        $coverage=@(foreach($u in $population){$r=$reg[$u.id];[pscustomobject]@{Nome=$u.displayName;Email=$u.userPrincipalName;Departamento=$u.department;Cargo=$u.jobTitle;'MFA apto'=if(!$r){'Sem relatório'}else{IgmYesNo $r.isMfaCapable};'MFA registrado'=if(!$r){'Sem relatório'}else{IgmYesNo $r.isMfaRegistered};'Passwordless'=if(!$r){'Sem relatório'}else{IgmYesNo $r.isPasswordlessCapable};'SSPR apto'=if(!$r){'Sem relatório'}else{IgmYesNo $r.isSsprCapable};Métodos=if($r){$r.methodsRegistered -join ', '}else{''};'Atualizado em'=if($r){$r.lastUpdatedDateTime}else{''}}})
        $roleNames=@{};$roleRows=New-Object 'System.Collections.Generic.List[object]';$roleError=$false
        try{
            foreach($d in (GetAll "$base/roleManagement/directory/roleDefinitions")){$roleNames[$d.id]=$d.displayName}
            foreach($mode in @('Ativa','Elegível PIM')){
                $path=if($mode -eq 'Ativa'){'roleAssignments'}else{'roleEligibilityScheduleInstances'}
                try{
                    foreach($a in (GetAll "$base/roleManagement/directory/$path")){
                        $principals=@();$origin='Direta';$p=$mapUsers[$a.principalId]
                        if($p){$principals=@($p)}else{
                            try{$group=Graph GET "$base/groups/$($a.principalId)?%24select=id,displayName" $null;$origin="Grupo: $($group.displayName)";$principals=@(GetAll "$base/groups/$($a.principalId)/transitiveMembers/microsoft.graph.user?%24select=id,displayName,userPrincipalName,accountEnabled,userType")}
                            catch{$roleError=$true;$roleRows.Add([pscustomobject]@{Nome='Principal não resolvido (grupo, aplicação ou sem acesso)';Email='';Tipo='Não identificado';Funcao=$roleNames[$a.roleDefinitionId];Atribuicao=$mode;Origem='Não resolvida';Escopo=$a.directoryScopeId;'MFA apto'='Sem relatório';Ativo='Não informado'});continue}
                        }
                        foreach($u in $principals){$r=$reg[$u.id];$roleRows.Add([pscustomobject]@{Nome=$u.displayName;Email=$u.userPrincipalName;Tipo=$u.userType;Funcao=$roleNames[$a.roleDefinitionId];Atribuicao=$mode;Origem=$origin;Escopo=$a.directoryScopeId;'MFA apto'=if($r){IgmYesNo $r.isMfaCapable}else{'Sem relatório'};Ativo=IgmYesNo $u.accountEnabled})}
                    }
                }catch{$roleError=$true}
            }
        }catch{$roleError=$true}
    }finally{$f.UseWaitCursor=$false}
    $known=@($coverage|Where-Object {$_.'MFA apto' -in @('Sim','Não')})
    $mfa=@($coverage|Where-Object {$_.'MFA apto' -eq 'Sim'})
    $missing=@($coverage|Where-Object {$_.'MFA apto' -eq 'Não'})
    $unknown=@($coverage|Where-Object {$_.'MFA apto' -notin @('Sim','Não')})
    $activeRoles=@($roleRows|Where-Object {$_.Atribuicao -eq 'Ativa'})
    $eligibleRoles=@($roleRows|Where-Object {$_.Atribuicao -eq 'Elegível PIM'})
    $activeUsers=@($activeRoles|Where-Object {$_.Email}|Group-Object Email)
    $privNoMfa=@($activeRoles|Where-Object {$_.Email -and $_.'MFA apto' -eq 'Não'})
    # Proxy only: four hygiene measures measured across active internal users; unknown never counted as passing.
    $checks=@()
    foreach($key in @('MFA apto','MFA registrado','Passwordless','SSPR apto')){
        $passed=@($coverage|Where-Object {$_.$key -eq 'Sim'}).Count
        $knownCount=@($coverage|Where-Object {$_.$key -in @('Sim','Não')}).Count
        $checks+= [pscustomobject]@{Controle=$key;Atendidos=$passed;Total=$population.Count;Conhecidos=$knownCount;Percentual=if($population.Count){[math]::Round(100*$passed/$population.Count,1)}else{'N/D'}}
    }
    $score=if(!$regError -and $population.Count -gt 0 -and @($checks|Where-Object {$_.Conhecidos -eq 0}).Count -eq 0){[math]::Round((($checks|Measure-Object Percentual -Average).Average),1)}else{'N/D'}
    $pct=if(!$regError -and $population.Count){[math]::Round(100*$mfa.Count/$population.Count,1).ToString()+'%'}else{'N/D'}
    $dash=New-Object Windows.Forms.Form;$dash.Text='Dashboard de Segurança | Identity Governance Manager';$dash.Size='1100,800';$dash.MinimumSize='850,650';$dash.StartPosition='CenterParent';$dash.Font=$f.Font;$dash.BackColor=[Drawing.Color]::FromArgb(242,246,251)
    $panel=New-Object Windows.Forms.FlowLayoutPanel;$panel.Dock='Fill';$panel.FlowDirection='TopDown';$panel.WrapContents=$false;$panel.AutoScroll=$true;$panel.Padding='18,15,18,15';$dash.Controls.Add($panel)
    $titleLabel=New-Object Windows.Forms.Label;$titleLabel.Text='Indicadores de identidade';$titleLabel.Font=New-Object Drawing.Font('Segoe UI',22,[Drawing.FontStyle]::Bold);$titleLabel.Size='900,52';$panel.Controls.Add($titleLabel)
    $info=New-Object Windows.Forms.Label;$info.Text="Base: $($population.Count) usuários internos ativos (inclui contas técnicas Member). Consulta: $(Get-Date -Format 'dd/MM/yyyy HH:mm')`r`nMFA apto não significa MFA exigido. Relatório pode ter atraso. Funções incluem todas as funções Entra, não apenas as críticas."; $info.Size='940,65';$panel.Controls.Add($info)
    $cards=@(
      @{title="Contas liberadas sem login há mais de 30 dias: $(if($signInError){'N/D (consulta parcial)'}else{$inactive.Count})";desc='Último login bem-sucedido (interativo ou não interativo); todas as contas liberadas.';rows=$inactive},
      @{title="Usuários com entrada bloqueada: $($blocked.Count)";desc='Contas internas e convidadas com entrada desabilitada no Entra.';rows=$blocked},
      @{title="Contas liberadas sem data de login: $(if($signInError){'N/D (consulta parcial)'}else{$noHistory.Count})";desc='Sem histórico disponível não comprova ausência de login; revisar separadamente.';rows=$noHistory},
      @{title="Cobertura MFA: $pct";desc="$($mfa.Count) aptos | $($missing.Count) não aptos | $($unknown.Count) sem relatório";rows=$coverage},
      @{title="Usuários não aptos a MFA: $(if($regError){'N/D'}else{$missing.Count})";desc='Clique para identificar os usuários que precisam de tratamento.';rows=$missing},
      @{title="Usuários sem dados de MFA: $($unknown.Count)";desc='Ausência de relatório não significa ausência de MFA.';rows=$unknown},
      @{title="Acessos administrativos Entra: $($activeUsers.Count) usuários identificados$(if($roleError){' (parcial)'})";desc='Funções Entra ativas, incluindo acesso por grupos quando resolvido.';rows=$activeRoles},
      @{title="Elegíveis PIM: $($eligibleRoles.Count) registros$(if($roleError){' (parcial)'})";desc='Atribuições elegíveis não equivalem a privilégios ativos.';rows=$eligibleRoles},
      @{title="Funções ativas sem MFA apto: $(if($regError){'N/D'}else{$privNoMfa.Count}) registros$(if($roleError){' (parcial)'})";desc='Atenção: lista por atribuição; um usuário pode aparecer mais de uma vez.';rows=$privNoMfa},
      @{title="Índice de higiene de autenticação: $score$(if($score -ne 'N/D'){'%'})";desc='Indicador próprio: média de MFA apto, registro MFA, passwordless e SSPR apto. Não é maturidade completa nem Secure Score.';rows=$checks},
      @{title='Detalhamento do índice por usuário';desc='Consulte e exporte os quatro controles de autenticação por pessoa.';rows=$coverage}
    )
    foreach($card in $cards){
        $button=New-Object Windows.Forms.Button;$button.Width=940;$button.Height=76;$button.Text="$($card.title)`r`n$($card.desc)";$button.TextAlign='MiddleLeft';$button.Padding='14,0,8,0';$button.BackColor=[Drawing.Color]::White;$button.ForeColor=[Drawing.Color]::FromArgb(24,44,68);$button.FlatStyle='Flat';$button.Tag=$card
        $button.Add_Click({param($sender,$e) Run {IgmDashboardRows @($sender.Tag.rows) $sender.Tag.title}})
        $panel.Controls.Add($button)
    }
    if($regError -or $roleError -or $signInError){$warn=New-Object Windows.Forms.Label;$warn.Size='940,50';$warn.ForeColor=[Drawing.Color]::DarkRed;$warn.Text='Atenção: uma ou mais fontes não puderam ser consultadas. Indicadores podem estar incompletos.';$panel.Controls.Add($warn)}
    [void]$dash.ShowDialog();$dash.Dispose()
}

AddButton $top 'Conectar administração de identidades' {Connect $true $true}
AddButton $actions 'Usuários | Senha e MFA' {UserAdmin}


# Reorganized shell: home, contextual workspace and independent identity administration.
$palette=@{nav=[Drawing.Color]::FromArgb(18,34,57);ink=[Drawing.Color]::FromArgb(24,44,68);muted=[Drawing.Color]::FromArgb(91,108,128);accent=[Drawing.Color]::FromArgb(37,99,185);bg=[Drawing.Color]::FromArgb(242,246,251)}
$f.SuspendLayout()
$oldButtons=@($top.Controls)+@($actions.Controls)+@($bottom.Controls)
$map=@{};foreach($ctrl in $oldButtons){$map[$ctrl.Text]=$ctrl}
$f.Controls.Remove($top);$f.Controls.Remove($status);$f.Controls.Remove($split)
$root=New-Object Windows.Forms.TableLayoutPanel;$root.Dock='Fill';$root.ColumnCount=2;$root.RowCount=2
[void]$root.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Absolute',235)))
[void]$root.ColumnStyles.Add((New-Object Windows.Forms.ColumnStyle('Percent',100)))
[void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
[void]$root.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',36)))
$f.Controls.Add($root)
$nav=New-Object Windows.Forms.FlowLayoutPanel;$nav.Dock='Fill';$nav.FlowDirection='TopDown';$nav.WrapContents=$false;$nav.AutoScroll=$true;$nav.Padding='14,20,14,10';$nav.BackColor=$palette.nav
$root.Controls.Add($nav,0,0)
function NavText($text,$size,$color,$height){$l=New-Object Windows.Forms.Label;$l.Text=$text;$l.Font=New-Object Drawing.Font('Segoe UI',$size);$l.ForeColor=$color;$l.Width=200;$l.Height=$height;$nav.Controls.Add($l)}
NavText 'IGM  /  IAM' 17 ([Drawing.Color]::White) 40
NavText 'IDENTITY GOVERNANCE' 9 ([Drawing.Color]::LightSteelBlue) 40
function NavButton($name,$action){$b=New-Object Windows.Forms.Button;$b.Text=$name;$b.Width=200;$b.Height=43;$b.TextAlign='MiddleLeft';$b.Padding='12,0,0,0';$b.FlatStyle='Flat';$b.FlatAppearance.BorderSize=0;$b.FlatAppearance.MouseOverBackColor=[Drawing.Color]::FromArgb(41,65,94);$b.BackColor=$palette.nav;$b.ForeColor=[Drawing.Color]::White;$b.Tag=$action;$b.Add_Click({param($sender,$e) Run $sender.Tag});$nav.Controls.Add($b)}
NavButton 'Visão geral' {ShowHome}
NavText 'GOVERNANÇA DE ACESSOS' 9 ([Drawing.Color]::LightSteelBlue) 34
NavButton 'Catálogos e grupos' {ShowWorkspace 3}
NavButton 'Pacotes e recursos' {ShowWorkspace 0}
NavButton 'Políticas de acesso' {ShowWorkspace 1}
NavButton 'Atribuições' {ShowWorkspace 2}
NavText 'ADMINISTRAÇÃO' 9 ([Drawing.Color]::LightSteelBlue) 38
NavButton 'Usuários | Senha e MFA' {UserAdmin}
NavButton 'Ficha completa do usuário' {IgmUserProfile}
NavButton 'Dashboard de segurança' {IgmDashboard}
NavButton 'Auditoria local' {Start-Process explorer.exe $dir}
NavButton 'Conexão e ajuda' {ShowHome}
$main=New-Object Windows.Forms.Panel;$main.Dock='Fill';$main.Padding='18,12,18,12';$root.Controls.Add($main,1,0)
$status.Dock='Fill';$status.BackColor=[Drawing.Color]::White;$status.ForeColor=$palette.muted;$root.Controls.Add($status,0,1);$root.SetColumnSpan($status,2)
$workspace=New-Object Windows.Forms.TableLayoutPanel;$workspace.Dock='Fill';$workspace.RowCount=3;$workspace.ColumnCount=1
[void]$workspace.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',44)))
[void]$workspace.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',30)))
[void]$workspace.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)))
$main.Controls.Add($workspace)
$heading=New-Object Windows.Forms.Label;$heading.Dock='Fill';$heading.Font=New-Object Drawing.Font('Segoe UI',19,[Drawing.FontStyle]::Bold);$heading.ForeColor=$palette.ink;$heading.Text='Governança de acessos';$workspace.Controls.Add($heading,0,0)
$subheading=New-Object Windows.Forms.Label;$subheading.Dock='Fill';$subheading.ForeColor=$palette.muted;$subheading.Text='Selecione um catálogo e depois um pacote.';$workspace.Controls.Add($subheading,0,1)
$split.Dock='Fill';$split.SplitterDistance=350;$workspace.Controls.Add($split,0,2)
$left.Padding='6,6,6,6';$cats.BorderStyle='FixedSingle';$pkgs.BorderStyle='FixedSingle';$cats.HorizontalScrollbar=$true;$pkgs.HorizontalScrollbar=$true
$right.Controls.Remove($actions);$right.Controls.Remove($bottom);$right.Controls.Remove($tabs);$right.RowCount=1;$right.RowStyles.Clear();[void]$right.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));$right.Controls.Add($tabs,0,0)
$tabs.ItemSize='155,36';$tabs.SizeMode='Fixed'
$script:contextBars=@()
function ContextActions($list,$names,$hint){$page=$list.Parent;$page.Controls.Remove($list);$grid=New-Object Windows.Forms.TableLayoutPanel;$grid.Dock='Fill';$grid.RowCount=3;$grid.ColumnCount=1;$grid.Padding='9,9,9,9';[void]$grid.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',42)));[void]$grid.RowStyles.Add((New-Object Windows.Forms.RowStyle('Absolute',98)));[void]$grid.RowStyles.Add((New-Object Windows.Forms.RowStyle('Percent',100)));$page.Controls.Add($grid);$h=New-Object Windows.Forms.Label;$h.Text=$hint;$h.Dock='Fill';$h.ForeColor=$palette.muted;$grid.Controls.Add($h,0,0);$bar=New-Object Windows.Forms.FlowLayoutPanel;$bar.Dock='Fill';$bar.AutoScroll=$true;foreach($name in $names){if($map.ContainsKey($name)){$bar.Controls.Add($map[$name])}};$grid.Controls.Add($bar,0,1);$script:contextBars+=@(@{grid=$grid;bar=$bar;names=$names});$list.BorderStyle='FixedSingle';$list.Dock='Fill';$grid.Controls.Add($list,0,2)}
ContextActions $resList @('Novo pacote','Editar nome','Publicar / ocultar','Clonar recursos','Vincular grupo','Desvincular recurso','Exportar pacote JSON') 'Selecione o pacote à esquerda. Gerencie os grupos e a visibilidade nesta aba.'
ContextActions $polList @('Nova política automática','Copiar aprovação de outro pacote','Ver política JSON','Editar política') 'Crie ou consulte políticas para o pacote selecionado.'
ContextActions $assList @() 'Consulte os usuários atribuídos e o estado de provisionamento.'
ContextActions $catList @('Novo catálogo','Adicionar grupo ao catálogo') 'Selecione um catálogo para consultar seus recursos e cadastrar grupos.'
$homePanel=New-Object Windows.Forms.FlowLayoutPanel;$homePanel.Dock='Fill';$homePanel.FlowDirection='TopDown';$homePanel.WrapContents=$false;$homePanel.AutoScroll=$true;$homePanel.Padding='22,16,18,12';$main.Controls.Add($homePanel)
function HomeText($text,$size,$color,$height){$l=New-Object Windows.Forms.Label;$l.Text=$text;$l.Font=New-Object Drawing.Font('Segoe UI',$size);$l.ForeColor=$color;$l.Width=760;$l.Height=$height;$homePanel.Controls.Add($l)}
HomeText 'Central de identidades' 25 $palette.ink 58
HomeText 'Administre o ciclo de vida de acessos e usuários em um único lugar.' 12 $palette.muted 45
HomeText '01  |  Conecte sua conta corporativa' 16 $palette.ink 43
HomeText 'Selecione somente o nível de acesso necessário para a atividade.' 11 $palette.muted 38
$conn=New-Object Windows.Forms.FlowLayoutPanel;$conn.Width=760;$conn.Height=55;$homePanel.Controls.Add($conn)
$modePick=New-Object Windows.Forms.ComboBox;$modePick.DropDownStyle='DropDownList';$modePick.Width=345;$modePick.Items.AddRange(@('Somente leitura','Governança de acessos (alterações)','Administração de identidades (senha e MFA)','Consulta completa de usuário','Administração completa de usuário','Dashboard de segurança (leitura)'));$modePick.SelectedIndex=0;$conn.Controls.Add($modePick)
AddButton $conn 'Conectar Microsoft Entra' {switch($modePick.SelectedIndex){0 {Connect $false};1 {Connect $true};2 {Connect $true $true};3 {Connect $false $false $true};4 {Connect $true $false $true};5 {Connect $false $false $false $true}}}
$ops=New-Object Windows.Forms.FlowLayoutPanel;$ops.Width=760;$ops.Height=53;$homePanel.Controls.Add($ops);$ops.Controls.Add($map['Atualizar']);$ops.Controls.Add($map['Desconectar'])
HomeText '02  |  Escolha o módulo' 16 $palette.ink 48
$profileLabel=New-Object Windows.Forms.Label;$profileLabel.Width=760;$profileLabel.Height=46;$profileLabel.ForeColor=$palette.accent;$profileLabel.Font=New-Object Drawing.Font('Segoe UI',12,[Drawing.FontStyle]::Bold);$homePanel.Controls.Add($profileLabel)
$script:homeCards=@{}
function HomeCard($title,$desc,$action){$panel=New-Object Windows.Forms.Panel;$panel.Width=760;$panel.Height=83;$panel.BackColor=[Drawing.Color]::White;$panel.Margin='0,0,0,8';$homePanel.Controls.Add($panel);$script:homeCards[$title]=$panel;$l=New-Object Windows.Forms.Label;$l.Text=$title;$l.Font=New-Object Drawing.Font('Segoe UI',13,[Drawing.FontStyle]::Bold);$l.ForeColor=$palette.ink;$l.Location='14,8';$l.Size='560,28';$panel.Controls.Add($l);$d=New-Object Windows.Forms.Label;$d.Text=$desc;$d.ForeColor=$palette.muted;$d.Location='14,39';$d.Size='560,37';$panel.Controls.Add($d);$b=New-Object Windows.Forms.Button;$b.Text='Abrir';$b.Location='640,19';$b.Size='95,38';$b.FlatStyle='Flat';$b.BackColor=$palette.accent;$b.ForeColor=[Drawing.Color]::White;$b.Tag=$action;$b.Add_Click({param($sender,$e) Run $sender.Tag});$panel.Controls.Add($b)}
HomeCard 'Governança de acessos' 'Catálogos, pacotes, grupos, clonagem e políticas.' {ShowWorkspace 0}
HomeCard 'Administração de usuários' 'Consultar usuário, redefinir senha e gerenciar métodos MFA.' {UserAdmin}
HomeCard 'Ficha completa do usuário' 'Pacotes, licenças e métodos de autenticação em um só lugar.' {IgmUserProfile}
HomeCard 'Dashboard de segurança' 'MFA, funções privilegiadas, higiene de autenticação e exportação Excel.' {IgmDashboard}
HomeCard 'Auditoria' 'Consultar registros de operações e backups locais.' {Start-Process explorer.exe $dir}
HomeText 'Dica: novos pacotes são criados ocultos. Revise configurações antes de publicar.' 10 $palette.muted 40
function ShowHome {$workspace.Visible=$false;$homePanel.Visible=$true;$homePanel.BringToFront()}
function ShowWorkspace($index){if(-not $script:connected){ShowHome;return};if($script:mode -eq 'users'){throw 'Este modo é exclusivo para administração de usuários.'};if(-not (Get-Command Get-MgContext -ErrorAction SilentlyContinue) -or -not (Get-MgContext)){ShowHome;[Windows.Forms.MessageBox]::Show('Conecte sua conta corporativa na tela inicial.','Conexão necessária')|Out-Null;return};$homePanel.Visible=$false;$workspace.Visible=$true;$workspace.BringToFront();$tabs.SelectedIndex=$index}

function Update-IgmView {
    if(!$profileLabel){return}
    $online=$script:connected
    $gov=$online -and $script:mode -in @('read','write')
    $admin=$online -and $script:mode -eq 'write'
    $usersOnly=$online -and $script:mode -eq 'users'
    $dashboardOnly=$online -and $script:mode -eq 'dashboard'
    $profileOnly=$online -and $script:mode -in @('profile-read','profile-write')
    foreach($item in $nav.Controls){
        if($item.Text -in @('Catálogos e grupos','Pacotes e recursos','Políticas de acesso','Atribuições','GOVERNANÇA DE ACESSOS')){$item.Visible=$gov}
        if($item.Text -in @('Usuários | Senha e MFA','ADMINISTRAÇÃO')){$item.Visible=$usersOnly}
        if($item.Text -eq 'Ficha completa do usuário'){$item.Visible=$profileOnly}
        if($item.Text -eq 'Dashboard de segurança'){$item.Visible=$dashboardOnly}
        if($item.Text -eq 'Auditoria local'){$item.Visible=$online}
    }
    $script:homeCards['Governança de acessos'].Visible=$gov
    $script:homeCards['Administração de usuários'].Visible=$usersOnly
    $script:homeCards['Ficha completa do usuário'].Visible=$profileOnly
    $script:homeCards['Dashboard de segurança'].Visible=$dashboardOnly
    $script:homeCards['Auditoria'].Visible=$online
    $profileLabel.Text=if(!$online){'Conecte-se para liberar os módulos disponíveis.'}elseif($dashboardOnly){'Modo: dashboard de segurança • somente leitura'}elseif($profileOnly){if($script:mode -eq 'profile-write'){'Modo: administração completa de usuário'}else{'Modo: consulta completa de usuário • somente leitura'}}elseif($usersOnly){'Modo: administração de usuários • senha e MFA'}elseif($admin){'Modo: governança de acessos • consulta e alterações'}else{'Modo: somente leitura • nenhuma alteração permitida'}
    $map['Atualizar'].Visible=$gov
    $map['Desconectar'].Visible=$online
    foreach($name in @('Novo catálogo','Novo pacote','Editar nome','Publicar / ocultar','Clonar recursos','Vincular grupo','Desvincular recurso','Nova política automática','Copiar aprovação de outro pacote','Adicionar grupo ao catálogo','Editar política')){
        $map[$name].Visible=$admin
        $map[$name].Enabled=($name -eq 'Novo catálogo' -or (($name -in @('Novo pacote','Adicionar grupo ao catálogo')) -and $cats.SelectedIndex -ge 0) -or ($pkgs.SelectedIndex -ge 0 -and $null -ne $script:detail))
    }
    $map['Editar política'].Enabled=($admin -and $polList.SelectedIndex -ge 0 -and $null -ne $script:detail)
    foreach($name in @('Exportar pacote JSON','Ver política JSON')){$map[$name].Visible=$gov;$map[$name].Enabled=($pkgs.SelectedIndex -ge 0 -and $null -ne $script:detail)}
    foreach($entry in $script:contextBars){$shown=@($entry.names|Where-Object {$admin -or $_ -in @('Exportar pacote JSON','Ver política JSON')});$entry.grid.RowStyles[1].Height=if(!$shown.Count){0}elseif($shown.Count -le 2){52}else{98}}
}

$map['Novo pacote'].Text='+ Criar pacote'
$map['Editar nome'].Text='Editar dados'
$map['Clonar recursos'].Text='Duplicar pacote (grupos)'
$map['Vincular grupo'].Text='+ Incluir grupo'
$map['Desvincular recurso'].Text='Remover grupo selecionado'
$map['Ver política JSON'].Text='Ver aprovadores e configurações'
$map['Exportar pacote JSON'].Text='Exportar detalhes';$polList.Add_DoubleClick({Run $map['Ver política JSON'].Tag});$polList.Add_SelectedIndexChanged({Update-IgmView})
$map['Copiar aprovação de outro pacote'].Text='Copiar aprovação existente'
$f.ResumeLayout($true)
ShowHome
Update-IgmView

[void]$f.ShowDialog()
