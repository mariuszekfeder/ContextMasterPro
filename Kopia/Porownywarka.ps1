param(
    [ValidateSet('Gui','Capture','Scan','ReadMenu','MenuStream','WriteObservations')][string]$Mode = 'Gui',
    [string]$Extension = '',
    [string]$OutputPath,
    [Collections.Concurrent.ConcurrentDictionary[string,object]]$MenuEvents,
    [Collections.Concurrent.ConcurrentQueue[object]]$Observations,
    [string]$ObservationPath,
    [string]$StopPath,
    [Threading.CancellationTokenSource]$ObservationStop,
    [switch]$IncludeSubmenus
)
$ErrorActionPreference = 'Stop'
$classesRoots = @('HKEY_CURRENT_USER\Software\Classes','HKEY_LOCAL_MACHINE\Software\Classes')
$extensionRoots = @('HKEY_CURRENT_USER','HKEY_LOCAL_MACHINE')
$blockedPath = 'Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked'
$explorerPath = 'Registry::HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts'
$menuScopes = [ordered]@{
    'Wszystkie pliki' = @('*')
    'Foldery' = @('Folder')
    'Katalogi' = @('Directory')
    'Tło folderu' = @('Directory\Background')
    'Pulpit' = @('DesktopBackground')
    'Dyski' = @('Drive')
    'Wszystkie obiekty' = @('AllFilesystemObjects')
    'Ten komputer' = @('CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}')
    'Kosz systemowy' = @('CLSID\{645FF040-5081-101B-9F08-00AA002F954E}')
    'Biblioteki' = @('LibraryFolder', 'CLSID\{031E4825-7B94-4DC3-B131-E946B44C8DD5}')
}
$knownHandlerLabels = @{
    '{09799AFB-AD67-11D1-ABCD-00C04FC30936}' = 'Otwórz za pomocą'
    '{09A47860-11B0-4DA5-AFA5-26D86198A780}' = 'Microsoft Defender'
    '{90AA3A4E-1CBA-4233-B8BB-535773D48449}' = 'Przypnij do paska zadań'
    '{A2A9545D-A0C2-42B4-9708-A0B2BADD77C8}' = 'Przypnij do menu Start'
    '{A470F8CF-A1E8-4F65-8335-227475AA5C46}' = 'Szyfrowanie'
    '{E61BF828-5E63-4287-BEF1-60B1A4FDE0E3}' = 'Foldery robocze'
    '{F81E9010-6EA4-11CE-A7FF-00AA003CA9F6}' = 'Udziel dostępu do'
}
$shellMenuKinds = @{
    '::{645FF040-5081-101B-9F08-00AA002F954E}' = 'Kosz systemowy'
    '::{20D04FE0-3AEA-1069-A2D8-08002B30309D}' = 'Ten komputer'
    '::{031E4825-7B94-4DC3-B131-E946B44C8DD5}' = 'Biblioteki'
}

function Convert-Extension([string]$Text) {
    $value = $Text.Trim().TrimStart('.').ToLowerInvariant()
    if (!$value) { return '' }
    if ($value -notmatch '^[\p{L}\p{N}_+-]{1,32}$') { throw 'Podaj samo rozszerzenie, np. mp3.' }
    return ".$value"
}

function Read-Key([string]$Path) {
    Get-Item -LiteralPath "Registry::$Path" -ErrorAction SilentlyContinue
}

function Read-Values($Key) {
    if (!$Key) { return '' }
    @($Key.GetValueNames() | Sort-Object | ForEach-Object {
        $name = $_
        $value = $Key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
        if ($value -is [byte[]]) { $value = [Convert]::ToBase64String($value) }
        elseif ($value -is [array]) { $value = $value -join ' | ' }
        if (!$name) { $name = '(Domyślna)' }
        "$name = $value"
    }) -join [Environment]::NewLine
}

function Get-MenuDisplayName([string[]]$Candidates, [string]$Fallback) {
    foreach ($candidate in $Candidates) {
        if ([string]::IsNullOrWhiteSpace($candidate)) { continue }
        $name = $candidate
        if ($name.StartsWith('@')) {
            $buffer = [Text.StringBuilder]::new(2048)
            $resource = [Environment]::ExpandEnvironmentVariables($name)
            if ([ContextMenuReader.MenuResources]::SHLoadIndirectString($resource, $buffer, $buffer.Capacity, [IntPtr]::Zero) -ne 0) { continue }
            $name = $buffer.ToString()
        }
        if (![string]::IsNullOrWhiteSpace($name)) {
            return (($name -replace '(&&)|&', '$1') -replace '&&', '&').Trim()
        }
    }
    return $Fallback
}

function Get-RegisteredFileTypes {
    foreach ($root in $classesRoots) {
        $key = Read-Key $root
        if (!$key) { continue }
        try { $key.GetSubKeyNames() | Where-Object { $_ -match '^\.[\p{L}\p{N}_+-]{1,32}$' } }
        finally { $key.Dispose() }
    }
}

function Read-NestedCommands($Parent, [string]$Scope, [bool]$InheritedHidden) {
    $branch = $Parent.OpenSubKey('shell')
    if (!$branch) { return }
    try {
        foreach ($name in $branch.GetSubKeyNames()) {
            $item = $branch.OpenSubKey($name)
            if (!$item) { continue }
            try {
                $labels = @($item.GetValue('MUIVerb'), $item.GetValue(''))
                $label = Get-MenuDisplayName $labels $name
                $hidden = $InheritedHidden -or 'LegacyDisable' -in $item.GetValueNames() -or 'ProgrammaticAccessOnly' -in $item.GetValueNames()
                $details = Read-Values $item
                $command = $item.OpenSubKey('command')
                $target = ''
                if ($command) {
                    try {
                        $target = $command.GetValue('')
                        $details = "$details`r`n[command]`r`n$(Read-Values $command)"
                    } finally { $command.Dispose() }
                }
                [pscustomobject]@{
                    Id = $item.Name; Name = $label; Kind = 'Polecenie rejestru'; Scope = $Scope
                    State = if ($hidden) { 'Ukryty' } else { 'Zarejestrowano' }
                    Target = "$target"; Source = $item.Name; Details = $details
                    DisplayName = $label; ShiftOnly = 'Extended' -in $item.GetValueNames(); Nested = $true
                }
                Read-NestedCommands $item $Scope $hidden
            } finally { $item.Dispose() }
        }
    } finally { $branch.Dispose() }
}

function Read-Registrations([string]$Suffix) {
    if (!('ContextMenuReader.MenuResources' -as [type])) {
        Add-Type -Namespace ContextMenuReader -Name MenuResources -MemberDefinition @'
    [System.Runtime.InteropServices.DllImport("shlwapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
    public static extern int SHLoadIndirectString(string source, System.Text.StringBuilder text, int length, IntPtr reserved);
'@
    }
    $rows = [Collections.Generic.List[object]]::new()
    $warnings = [Collections.Generic.List[string]]::new()
    $scopes = [Collections.Generic.List[string]]::new()
    foreach ($group in $menuScopes.Values) { foreach ($scope in $group) { $scopes.Add($scope) } }
    $generalScopes = $scopes.ToArray()
    if ($Suffix) {
        $scopes.Add($Suffix)
        $scopes.Add("SystemFileAssociations\$Suffix")
        $choice = Get-Item -LiteralPath "$explorerPath\$Suffix\UserChoice" -ErrorAction SilentlyContinue
        if ($choice -and $choice.GetValue('ProgId')) { $scopes.Add($choice.GetValue('ProgId')) }
        foreach ($root in $classesRoots) {
            $key = Read-Key "$root\$Suffix"
            if (!$key) { continue }
            if ($key.GetValue('')) { $scopes.Add($key.GetValue('')) }
            if ($key.GetValue('PerceivedType')) { $scopes.Add("SystemFileAssociations\$($key.GetValue('PerceivedType'))") }
        }
    }
    else {
        $warnings.Add('Brak rozszerzenia pliku. Zapis obejmuje wpisy ogólne. Aby dodać skojarzenia danego formatu, wpisz np. mp3.')
    }
    $blocked = @{}
    foreach ($root in $extensionRoots) {
        $key = Read-Key "$root\$blockedPath"
        if ($key) { foreach ($id in $key.GetValueNames()) { $blocked[$id] = $true } }
    }
    foreach ($root in $classesRoots) {
        foreach ($scope in ($scopes | Select-Object -Unique)) {
            foreach ($branch in 'shell','shellex\ContextMenuHandlers','shellex\-ContextMenuHandlers') {
                $parent = Read-Key "$root\$scope\$branch"
                if (!$parent) { continue }
                foreach ($name in $parent.GetSubKeyNames()) {
                    try {
                        $item = $parent.OpenSubKey($name)
                        if (!$item) { continue }
                        $default = $item.GetValue('')
                        $title = $name
                        $target = ''
                        $kind = 'Polecenie rejestru'
                        $state = 'Zarejestrowano'
                        $shiftOnly = $false
                        $labels = @()
                        $details = Read-Values $item
                        $id = $item.GetValue('ExplorerCommandHandler')
                        if ($branch -ne 'shell') {
                            $kind = 'Rozszerzenie klasyczne'
                            $id = if ($default) { $default } else { $name }
                            $handlerId = if ("$default" -match '^\{[a-fA-F0-9-]{36}\}$') { $default } else { $name }
                            if ($name -notmatch '^\{[a-fA-F0-9-]{36}\}$') { $labels = @($name) }
                            if ($branch -eq 'shellex\-ContextMenuHandlers') { $state = 'Wyłączony' }
                        }
                        else {
                            $title = $item.GetValue('MUIVerb', $default)
                            if (!$title) { $title = $name }
                            $labels = @($item.GetValue('MUIVerb'), $default)
                            $command = $item.OpenSubKey('command')
                            if ($command) {
                                $target = $command.GetValue('')
                                $details = "$details$([Environment]::NewLine)[command]$([Environment]::NewLine)$(Read-Values $command)"
                                $command.Dispose()
                            }
                            if ($item.GetValueNames() -contains 'LegacyDisable' -or $item.GetValueNames() -contains 'ProgrammaticAccessOnly') { $state = 'Ukryty' }
                            $shiftOnly = $item.GetValueNames() -contains 'Extended'
                        }
                        if ("$id" -match '^\{[a-fA-F0-9-]{36}\}$') {
                            foreach ($classRoot in $classesRoots) {
                                $class = Read-Key "$classRoot\CLSID\$id"
                                if (!$class) { continue }
                                try {
                                    if ($branch -ne 'shell') {
                                        if ($class.GetValue('')) { $title = $class.GetValue('') }
                                        $labels = @($class.GetValue('LocalizedString'), $class.GetValue('')) + $labels
                                    }
                                    $server = $class.OpenSubKey('InprocServer32')
                                    if (!$server) { $server = $class.OpenSubKey('LocalServer32') }
                                    if ($server) { try { $target = $server.GetValue('') } finally { $server.Dispose() } }
                                }
                                finally { $class.Dispose() }
                                break
                            }
                            if ($blocked.ContainsKey($id)) { $state = 'Zablokowany (CLSID)' }
                            $details = "$details$([Environment]::NewLine)CLSID: $id"
                        }
                        if ($branch -ne 'shell' -and $knownHandlerLabels.ContainsKey($handlerId)) {
                            $labels = @($knownHandlerLabels[$handlerId]) + $labels
                        }
                        elseif ($branch -ne 'shell' -and $name -in @('7-Zip', 'AIMP', 'FileConverterExtension')) {
                            $labels = @(($name -replace '^FileConverterExtension$', 'File Converter')) + $labels
                        }
                        $rows.Add([pscustomobject]@{
                            Id = $item.Name; Name = "$title"; Kind = $kind; Scope = $scope
                            State = $state; Target = "$target"; Source = $item.Name; Details = $details
                            DisplayName = Get-MenuDisplayName $labels $name
                            ShiftOnly = $shiftOnly
                        })
                        if ($IncludeSubmenus -and $branch -eq 'shell') {
                            foreach ($nested in (Read-NestedCommands $item $scope ($state -ne 'Zarejestrowano'))) {
                                $rows.Add($nested)
                            }
                        }
                    }
                    catch { $warnings.Add("Pominięto $root\$scope\$branch\$name – $($_.Exception.Message)") }
                    finally { if ($item) { $item.Dispose(); $item = $null } }
                }
            }
        }
    }

    $appxComplete = $true
    $appxInventoryAvailable = $true
    $appxFailures = [Collections.Generic.List[string]]::new()
    try { $packages = @(Get-AppxPackage -ErrorAction Stop) }
    catch {
        $warnings.Add("Standardowy odczyt MSIX jest niedostępny: $($_.Exception.Message). Użyto rejestru bieżącego konta.")
        $repository = Read-Key 'HKEY_CURRENT_USER\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages'
        if (!$repository) {
            $packages = @()
            $appxComplete = $false
            $appxInventoryAvailable = $false
            $warnings.Add('Brak dostępu do rejestru pakietów bieżącego konta.')
        }
        else {
            $packages = @(foreach ($fullName in $repository.GetSubKeyNames()) {
                $name, $version, $architecture, $resource, $publisher = $fullName -split '_', 5
                if (!$publisher -or $resource) { continue }
                $registration = $repository.OpenSubKey($fullName)
                if (!$registration) { $appxComplete = $false; $appxFailures.Add("$($name)_$publisher"); continue }
                try {
                    [pscustomobject]@{
                        Name = $name; PackageFullName = $fullName
                        PackageFamilyName = "$($name)_$publisher"
                        InstallLocation = $registration.GetValue('PackageRootFolder')
                    }
                }
                finally { $registration.Dispose() }
            })
            $repository.Dispose()
        }
    }
    foreach ($package in $packages) {
        try {
            $manifestPath = if ($package.InstallLocation) { Join-Path $package.InstallLocation 'AppxManifest.xml' }
            $manifest = if ($manifestPath -and (Test-Path -LiteralPath $manifestPath)) {
                [xml](Get-Content -LiteralPath $manifestPath -Raw -Encoding UTF8)
            } else {
                Get-AppxPackageManifest -Package $package.PackageFullName -ErrorAction Stop
            }
            $nodes = $manifest.SelectNodes("//*[local-name()='Extension' and @Category='windows.fileExplorerContextMenus']//*[local-name()='ItemType']")
            foreach ($node in $nodes) {
                $scope = $node.GetAttribute('Type')
                if ($scope -notin $scopes) { continue }
                foreach ($verb in $node.SelectNodes("*[local-name()='Verb']")) {
                    $id = $verb.GetAttribute('Clsid')
                    $verbId = $verb.GetAttribute('Id')
                    $class = $manifest.SelectNodes("//*[local-name()='Class' and @Id]") | Where-Object { $_.GetAttribute('Id') -eq $id } | Select-Object -First 1
                    $target = if ($class) { $class.GetAttribute('Path') } else { '' }
                    $title = [string]$manifest.Package.Properties.DisplayName
                    if (!$title -or $title -like 'ms-resource:*') { $title = $package.Name }
                    $rows.Add([pscustomobject]@{
                        Id = "MSIX|$($package.PackageFamilyName)|$scope|$verbId|$id"
                        Name = $title; Kind = 'Rozszerzenie MSIX'; Scope = $scope
                        State = if ($blocked.ContainsKey('{' + $id.Trim('{}') + '}')) { 'Zablokowany (CLSID)' } else { 'Zarejestrowano' }
                        Target = $target; Source = $package.PackageFullName
                        Details = "Manifest: $manifestPath$([Environment]::NewLine)Id polecenia: $verbId$([Environment]::NewLine)CLSID: $id"
                        DisplayName = $title
                    })
                }
            }
        }
        catch {
            $appxComplete = $false
            $appxFailures.Add($package.PackageFamilyName)
            $warnings.Add("Pominięto manifest $($package.Name) – $($_.Exception.Message)")
        }
    }
    [pscustomobject]@{
        Version = 1; Generated = (Get-Date).ToString('o'); Extension = $Suffix
        AppxComplete = $appxComplete; AppxInventoryAvailable = $appxInventoryAvailable
        AppxFailures = $appxFailures.ToArray(); Warnings = $warnings.ToArray()
        Entries = @($rows.ToArray() | Sort-Object Scope,Kind,Name,Source)
        FileTypes = @(Get-RegisteredFileTypes | Sort-Object -Unique)
        FileTypeScopes = @($scopes | Where-Object { $_ -notin $generalScopes } | Select-Object -Unique)
        IncludesSubmenus = $IncludeSubmenus.IsPresent
    }
}

function Read-Snapshot([string]$Path) {
    $snapshot = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($snapshot.Version -ne 1 -or $null -eq $snapshot.Entries -or @($snapshot.Entries | Where-Object { !$_.Id }).Count) {
        throw 'Ten plik nie jest zapisem z Porównywarki menu kontekstowego.'
    }
    $snapshot
}

function Compare-Snapshot($Before, $After) {
    if ($Before.Extension -ne $After.Extension) { throw 'Oba zapisy muszą mieć to samo rozszerzenie pliku.' }
    $left = @{}
    $right = @{}
    foreach ($entry in $Before.Entries) { $left[$entry.Id] = $entry }
    foreach ($entry in $After.Entries) { $right[$entry.Id] = $entry }
    $fields = 'Id','Name','Kind','Scope','State','Target','Source','Details'
    $includesCatalog = $Before.PSObject.Properties['FileTypes'] -and $After.PSObject.Properties['FileTypes']
    $catalogScopes = $menuScopes['Ten komputer'] + $menuScopes['Kosz systemowy'] + $menuScopes['Biblioteki']
    foreach ($id in (@($left.Keys) + @($right.Keys) | Sort-Object -Unique)) {
        $old = $left[$id]
        $new = $right[$id]
        if ($old -and $new) {
            if (($old | Select-Object $fields | ConvertTo-Json -Compress) -cne ($new | Select-Object $fields | ConvertTo-Json -Compress)) {
                [pscustomobject]@{ Change = 'Zmieniono'; Old = $old; New = $new }
            }
            continue
        }
        $entry = if ($new) { $new } else { $old }
        if ($entry.Nested -and (!$Before.IncludesSubmenus -or !$After.IncludesSubmenus)) { continue }
        if (!$includesCatalog -and ($entry.Scope -in $catalogScopes -or $entry.Source -like '*\-ContextMenuHandlers\*')) { continue }
        $change = if ($new) { 'Dodano' } else { 'Usunięto' }
        if ($entry.Kind -eq 'Rozszerzenie MSIX') {
            $missing = if ($new) { $Before } else { $After }
            $family = ($entry.Id -split '\|', 3)[1]
            $couldBeMissing = if ($missing.PSObject.Properties['AppxInventoryAvailable']) {
                !$missing.AppxInventoryAvailable -or $family -in $missing.AppxFailures
            } else {
                !$missing.AppxComplete
            }
            if ($couldBeMissing) { $change = 'MSIX – do weryfikacji' }
        }
        [pscustomobject]@{ Change = $change; Old = $old; New = $new }
    }
}

function Find-MenuAncestor($Element, [int]$ProcessId, $Walker, [string[]]$PopupClasses) {
    $popup = $null
    while ($Element -and $Element.Current.ProcessId -eq $ProcessId) {
        $info = $Element.Current
        if ($info.ControlType -eq [Windows.Automation.ControlType]::Menu -or $info.ClassName -eq 'MenuFlyoutPresenter') {
            return $Element
        }
        if (!$popup -and $info.ClassName -in $PopupClasses) {
            $popup = $Element
        }
        $Element = $Walker.GetParent($Element)
    }
    return $popup
}

function Get-VisibleMenuItems($Root, $Walker, $ItemCondition, $ItemTypes) {
    if (!$Root) { return }
    $items = $Root.FindAll([Windows.Automation.TreeScope]::Descendants, $ItemCondition)
    foreach ($item in $items) {
        $info = $item.Current
        $separator = $info.ControlType -eq [Windows.Automation.ControlType]::Separator
        if ($info.IsOffscreen -or (!$separator -and [string]::IsNullOrWhiteSpace($info.Name))) { continue }
        $ancestor = $Walker.GetParent($item)
        while ($ancestor -and !$ancestor.Equals($Root) -and $ancestor.Current.ControlType -notin $ItemTypes) {
            $ancestor = $Walker.GetParent($ancestor)
        }
        if (!$ancestor -or !$ancestor.Equals($Root)) { continue }
        $submenu = $false
        $children = @()
        if (!$separator) {
            try {
                $pattern = $null
                if ($item.TryGetCurrentPattern([Windows.Automation.ExpandCollapsePattern]::Pattern, [ref]$pattern)) {
                    $state = $pattern.Current.ExpandCollapseState
                    $submenu = $state -ne [Windows.Automation.ExpandCollapseState]::LeafNode
                    if ($state -in [Windows.Automation.ExpandCollapseState]::Expanded, [Windows.Automation.ExpandCollapseState]::PartiallyExpanded) {
                        $children = @(Get-VisibleMenuItems $item $Walker $ItemCondition $ItemTypes)
                    }
                }
            }
            catch [InvalidOperationException] { }
        }
        [pscustomobject]@{
            Name = if ($separator) { '' } else { ($info.Name -split "`t", 2)[0].Trim() }
            Separator = $separator; Submenu = $submenu; Enabled = $info.IsEnabled; Children = $children
        }
    }
}

function Get-CapturedMenuLayout([string[]]$Names, $NativeLayout, $AccessibleLayout) {
    $actions = @(foreach ($name in $Names) {
        [pscustomobject]@{ Name = $name; Submenu = $false; Enabled = $null; Separator = $false; Children = @() }
    })
    $separators = [Collections.Generic.HashSet[int]]::new()
    foreach ($layout in @(@{ Items = $NativeLayout }, @{ Items = $AccessibleLayout })) {
        $after = 0
        foreach ($item in $layout.Items) {
            if ($item.Separator) {
                if ($after -gt 0 -and $after -lt $actions.Count) { $null = $separators.Add($after) }
                continue
            }
            for ($index = $after; $index -lt $actions.Count; $index++) {
                if ($actions[$index].Name -cne $item.Name) { continue }
                $actions[$index].Submenu = $actions[$index].Submenu -or $item.Submenu
                if ($null -eq $actions[$index].Enabled) { $actions[$index].Enabled = $item.Enabled }
                if ($item.Children.Count -and !$actions[$index].Children.Count) {
                    $childNames = @($item.Children | Where-Object { !$_.Separator } | ForEach-Object Name)
                    $actions[$index].Children = @(Get-CapturedMenuLayout $childNames $item.Children @())
                }
                $after = $index + 1
                break
            }
        }
    }
    for ($index = 0; $index -lt $actions.Count; $index++) {
        if ($separators.Contains($index)) { [pscustomobject]@{ Separator = $true } }
        $actions[$index]
    }
}

function Merge-VisibleMenuNames([string[]]$NativeNames, [string[]]$AccessibleNames) {
    if (!$NativeNames.Count) { return $AccessibleNames }
    if (!$AccessibleNames.Count) { return $NativeNames }

    $result = [Collections.Generic.List[string]]::new()
    $counts = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
    foreach ($name in $NativeNames) {
        $result.Add($name)
        $counts[$name]++
    }

    $position = 0
    foreach ($name in $AccessibleNames) {
        $index = $result.FindIndex($position, [Predicate[string]]{ param($candidate) $candidate -ceq $name })
        if ($counts[$name] -gt 0) {
            $counts[$name]--
            if ($index -ge 0) { $position = $index + 1 }
        } else {
            $result.Insert($position, $name)
            $position++
        }
    }
    return $result.ToArray()
}

function Get-ExplorerHit([int]$ProcessId, $Walker, [bool]$Desktop) {
    $cursor = [ContextMenuReader.NativeWindows+Point]::new()
    if (![ContextMenuReader.NativeWindows]::GetPhysicalCursorPos([ref]$cursor)) { return }
    if ($Desktop) {
        $name = [ContextMenuReader.NativeWindows]::DesktopItemAtPoint($cursor)
        if ($name) { return [pscustomobject]@{ Kind = 'Item'; Name = $name } }
    }
    $point = [Windows.Point]::new($cursor.X, $cursor.Y)
    $element = [Windows.Automation.AutomationElement]::FromPoint($point)
    while ($element -and $element.Current.ProcessId -eq $ProcessId) {
        $info = $element.Current
        if ($info.ControlType -in [Windows.Automation.ControlType]::ListItem, [Windows.Automation.ControlType]::DataItem) {
            return [pscustomobject]@{ Kind = 'Item'; Name = $info.Name }
        }
        if ($info.ControlType -eq [Windows.Automation.ControlType]::TreeItem) {
            return [pscustomobject]@{ Kind = 'Navigation'; Name = $info.Name }
        }
        if ($info.ClassName -in 'UIItemsView', 'SysListView32') {
            return [pscustomobject]@{ Kind = 'Background'; Name = '' }
        }
        $element = $Walker.GetParent($element)
    }
}

function Get-ExplorerSelection($Shell, [IntPtr]$Window, [string]$Name) {
    $matches = @(foreach ($view in $Shell.Windows()) {
        if ([long]$view.HWND -ne $Window.ToInt64()) { continue }
        try {
            $selection = $view.Document.SelectedItems()
            if (!$Name -and $selection.Count -gt 1) {
                [pscustomobject]@{ Name = "$($selection.Count) elementów"; Path = ''; IsFolder = $false; Multiple = $true }
                continue
            }
            for ($index = 0; $index -lt $selection.Count; $index++) {
                $item = $selection.Item($index)
                if (!$Name -or $item.Name -eq $Name -or [IO.Path]::GetFileName($item.Path) -eq $Name) {
                    if ($selection.Count -gt 1) {
                        [pscustomobject]@{ Name = "$($selection.Count) elementów"; Path = ''; IsFolder = $false; Multiple = $true }
                    } else { $item }
                }
            }
        }
        catch [Runtime.InteropServices.COMException] { continue }
    })
    if ($matches.Count -eq 1) { return $matches[0] }
}

function Get-ExplorerLocationName($Shell, [IntPtr]$Window) {
    $names = @(foreach ($view in $Shell.Windows()) {
        if ([long]$view.HWND -eq $Window.ToInt64()) { $view.Document.Folder.Self.Name }
    })
    $distinct = @($names | Where-Object { $_ } | Select-Object -Unique)
    if ($distinct.Count -eq 1) { return $distinct[0] }
}

function Get-ShellMenuTarget($Shell, [IntPtr]$Window, $Hit, [bool]$Desktop) {
    if (!$Hit.Name) { return }
    if ($Desktop) {
        $items = $Shell.NameSpace(0).Items()
    } elseif ($Hit.Kind -eq 'Navigation') {
        $items = @($Shell.NameSpace(17).Items()) + @(
            foreach ($path in $shellMenuKinds.Keys) { $Shell.NameSpace($path).Self }
        )
    } else {
        return Get-ExplorerSelection $Shell $Window $Hit.Name
    }

    $matched = @($items | Where-Object { $_ -and $_.Name -eq $Hit.Name })
    if ($matched.Count -eq 1) { return $matched[0] }
}

function Test-ItemMenu([string[]]$Names) {
    foreach ($name in $Names) {
        if ($name -in @('Kopiuj jako ścieżkę', 'Copy as path', 'Zmień nazwę', 'Rename',
            'Otwórz w nowej karcie', 'Open in new tab', 'Otwórz w nowym oknie', 'Open in new window')) { return $true }
    }
    return $false
}

function Get-MenuTargetKind($Target, $Hit, [bool]$Desktop, [string[]]$Names) {
    if ($Desktop) {
        foreach ($name in $Names) {
            if ($name.TrimEnd(' ', '.', [char]0x2026) -in 'Opróżnij Kosz', 'Empty Recycle Bin') { return 'Kosz systemowy' }
        }
    }
    if ($Target) {
        if ($Target.Multiple) { return 'Wiele elementów' }
        $path = [string]$Target.Path
        $namespacePath = $path -replace '^shell:', ''
        if ($shellMenuKinds.ContainsKey($namespacePath)) { return $shellMenuKinds[$namespacePath] }
        if ($path -match '^[a-z]:\\$') { return 'Dysk' }
        if ($path -like '*.library-ms') { return 'Biblioteki' }
        if ($Target.IsFolder) {
            # Explorer also exposes physical archives as browsable folders.
            if ([IO.Path]::HasExtension($path) -and [IO.File]::Exists($path)) { return 'Plik' }
            return 'Folder'
        }
        return 'Plik'
    }
    foreach ($name in $Names) {
        if ($name -in 'Otwórz w nowej karcie', 'Open in new tab', 'Otwórz w nowym oknie', 'Open in new window') { return 'Folder' }
    }
    if ($Desktop) { return 'Pulpit' }
    if ($Hit.Kind -eq 'Background') { return 'Tło folderu' }
    return 'Inne menu'
}

function Get-FolderObservationGroup([string]$Path) {
    if (!$Path -or $Path -notmatch '^[a-z]:\\') { return 'Foldery' }
    $counts = @{}
    $files = 0
    $visited = 0
    try {
        foreach ($entry in [IO.Directory]::EnumerateFileSystemEntries($Path)) {
            if (++$visited -gt 200) { break }
            if ([IO.File]::GetAttributes($entry) -band [IO.FileAttributes]::Directory) { continue }
            $files++
            $category = switch -Regex ([IO.Path]::GetExtension($entry)) {
                '^\.(mp3|flac|wav|m4a|aac|ogg|opus|wma|ape|aiff?|dsf|alac|wv)$' { 'muzyka'; break }
                '^\.(exe|msi|msix|appx|com|dll|sys|bat|cmd|ps1)$' { 'programy'; break }
                '^\.(jpg|jpeg|png|gif|webp|bmp|tiff?|heic|avif|dng|cr2|nef)$' { 'obrazy'; break }
                '^\.(mp4|mkv|avi|mov|wmv|webm|m4v|mpg|mpeg|mts)$' { 'filmy'; break }
                '^\.(pdf|docx?|xlsx?|pptx?|odt|ods|rtf|txt)$' { 'dokumenty'; break }
                '^\.(zip|7z|rar|tar|gz|bz2|xz)$' { 'archiwa'; break }
            }
            if ($category) { $counts[$category]++ }
        }
    } catch { return 'Foldery' }
    foreach ($category in $counts.Keys) {
        if ($counts[$category] * 2 -gt $files) { return "Foldery – $category" }
    }
    return 'Foldery'
}

function Get-ObservationGroup([string]$Kind, [string]$Path) {
    switch ($Kind) {
        'Plik' {
            try { $extension = [IO.Path]::GetExtension($Path) }
            catch [ArgumentException] { return 'Pliki' }
            if ($extension -match '^\.[\p{L}\p{N}_+-]{1,32}$') { return "Pliki $($extension.ToLowerInvariant())" }
            return 'Pliki'
        }
        'Folder' { return Get-FolderObservationGroup $Path }
        'Dysk' { return 'Dyski' }
        'Tło folderu' { return 'Tło folderu' }
        'Pulpit' { return 'Pulpit' }
        'Kosz systemowy' { return 'Kosz systemowy' }
        'Ten komputer' { return 'Ten komputer' }
        'Biblioteki' { return 'Biblioteki' }
        'Wiele elementów' { return 'Wiele elementów' }
        default { return 'Nierozpoznane menu' }
    }
}

function Read-ObservedCatalog([string]$Path) {
    if (![IO.File]::Exists($Path)) { return [pscustomobject]@{ Version = 1; Groups = @() } }
    $catalog = [IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8) | ConvertFrom-Json
    if ($catalog.Version -ne 1 -or $null -eq $catalog.Groups) { throw 'Nieprawidłowy plik katalogu obserwacji.' }
    return $catalog
}

function Merge-ObservedLayout($Previous, $Current, [string]$At) {
    $matched = $Previous.Count -eq $Current.Count
    for ($index = 0; $matched -and $index -lt $Current.Count; $index++) {
        $matched = $Previous[$index].Name -ceq $Current[$index].Name -and
            [bool]$Previous[$index].Separator -eq [bool]$Current[$index].Separator
    }

    $previousByName = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $currentCounts = [Collections.Generic.Dictionary[string,int]]::new([StringComparer]::Ordinal)
    if (!$matched) {
        foreach ($item in $Previous) {
            if ($item.Separator -or !$item.Name) { continue }
            if ($previousByName.ContainsKey($item.Name)) { $previousByName[$item.Name] = $null }
            else { $previousByName[$item.Name] = $item }
        }
        foreach ($item in $Current) {
            if (!$item.Separator -and $item.Name) { $currentCounts[$item.Name]++ }
        }
    }

    for ($index = 0; $index -lt $Current.Count; $index++) {
        $item = $Current[$index].PSObject.Copy()
        if ($item.Submenu) {
            $previousItem = if ($matched) { $Previous[$index] }
                            elseif ($currentCounts[$item.Name] -eq 1) { $previousByName[$item.Name] }
            if ($item.Children.Count) {
                $children = @(Merge-ObservedLayout $previousItem.Children $item.Children $At)
                $item | Add-Member -Force NoteProperty Children $children
                $item | Add-Member -Force NoteProperty ChildrenAt $At
            } elseif ($previousItem.Children.Count) {
                $item | Add-Member -Force NoteProperty Children $previousItem.Children
                $item | Add-Member -Force NoteProperty ChildrenAt $previousItem.ChildrenAt
            }
        }
        $item
    }
}

function Get-ObservedSubmenuNames($Layout) {
    foreach ($item in $Layout) {
        foreach ($child in $item.Children) {
            if (!$child.Separator) { $child.Name }
        }
        if ($item.Children.Count) { Get-ObservedSubmenuNames $item.Children }
    }
}

function Merge-MenuObservations($Catalog, $Records) {
    $groups = [ordered]@{}
    foreach ($group in $Catalog.Groups) { $groups[$group.Name] = $group }
    foreach ($record in $Records) {
        if (!$record.Items.Count) { continue }
        if (!$groups.Contains($record.Group)) {
            $groups[$record.Group] = [pscustomobject]@{ Name = $record.Group; Actions = @() }
        }
        $group = $groups[$record.Group]
        $observedNames = @($record.Items) + @(Get-ObservedSubmenuNames $record.Layout)
        if (!$group.LastMenu -or [datetimeoffset]$record.At -ge [datetimeoffset]$group.LastMenu.At) {
            $layout = @(Merge-ObservedLayout $group.LastMenu.Layout $record.Layout $record.At)
            $group | Add-Member -Force NoteProperty LastMenu ([pscustomobject]@{
                Items = @($record.Items); At = $record.At; TargetName = $record.TargetName; Layout = $layout
            })
        }
        $actions = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
        foreach ($action in $group.Actions) { $actions[$action.Name] = $action }
        foreach ($seen in ($observedNames | Where-Object { ![string]::IsNullOrWhiteSpace($_) } | Group-Object -CaseSensitive)) {
            $isRootItem = $seen.Name -cin $record.Items
            if (!$actions.ContainsKey($seen.Name)) {
                $actions[$seen.Name] = [pscustomobject]@{
                    Name = $seen.Name; MaxOccurrences = $seen.Count; FirstSeen = $record.At; LastSeen = $record.At
                    SubmenuOnly = !$isRootItem
                }
                continue
            }
            $known = $actions[$seen.Name]
            if ($isRootItem -or !$known.PSObject.Properties['SubmenuOnly']) {
                $known | Add-Member -Force NoteProperty SubmenuOnly (!$isRootItem)
            }
            if ([datetimeoffset]$record.At -lt [datetimeoffset]$known.FirstSeen) { $known.FirstSeen = $record.At }
            if ([datetimeoffset]$record.At -gt [datetimeoffset]$known.LastSeen) { $known.LastSeen = $record.At }
            $known.MaxOccurrences = [math]::Max($known.MaxOccurrences, $seen.Count)
        }
        $group.Actions = @($actions.Values | Sort-Object Name)
    }
    $Catalog.Groups = @($groups.Values | Sort-Object Name)
    return $Catalog
}

function Limit-ObservationScans([string]$Path, [int]$Limit = 500) {
    $lines = [IO.File]::ReadAllLines($Path)
    if ($lines.Count -le $Limit) { return }

    $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $kept = [Collections.Generic.List[string]]::new()
    $trimmed = $false
    for ($index = $lines.Count - 1; $index -ge 0; $index--) {
        if ($lines[$index] -notmatch '^\s*\{\s*"ScanId"\s*:\s*"([0-9a-f-]{36})"') { continue }
        $id = $Matches[1]
        if (!$ids.Contains($id) -and $ids.Count -ge $Limit) {
            $trimmed = $true
            continue
        }
        $null = $ids.Add($id)
        $kept.Add($lines[$index])
    }
    if (!$trimmed) { return }

    $kept.Reverse()
    $tempPath = [IO.Path]::Combine([IO.Path]::GetDirectoryName($Path), [IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllLines($tempPath, $kept, [Text.UTF8Encoding]::new($false))
        [IO.File]::Replace($tempPath, $Path, [System.Management.Automation.Language.NullString]::Value)
    } finally {
        if ([IO.File]::Exists($tempPath)) { [IO.File]::Delete($tempPath) }
    }
}

function Save-MenuObservations([string]$Path, $Records, [int]$LockTimeout = 0) {
    $mutex = [Threading.Mutex]::new($false, 'Local\PorownywarkaMenuKontekstowegoObserwacje')
    $locked = $false
    try {
        try { $locked = $mutex.WaitOne($LockTimeout) }
        catch [Threading.AbandonedMutexException] { $locked = $true }
        if (!$locked) { return }

        $catalog = Merge-MenuObservations (Read-ObservedCatalog $Path) $Records
        $directory = [IO.Path]::GetDirectoryName($Path)
        $null = [IO.Directory]::CreateDirectory($directory)
        $tempPath = [IO.Path]::Combine($directory, [IO.Path]::GetRandomFileName())
        try {
            [IO.File]::WriteAllText($tempPath, ($catalog | ConvertTo-Json -Depth 100), [Text.UTF8Encoding]::new($false))
            if ([IO.File]::Exists($Path)) {
                [IO.File]::Replace($tempPath, $Path, [System.Management.Automation.Language.NullString]::Value)
            } else {
                [IO.File]::Move($tempPath, $Path)
            }
        }
        finally {
            if ([IO.File]::Exists($tempPath)) { [IO.File]::Delete($tempPath) }
        }
        $scans = @(foreach ($record in $Records) {
            if ($record.ScanId) { ConvertTo-Json -InputObject $record -Depth 100 -Compress }
        })
        if ($scans.Count) {
            $archive = [IO.Path]::ChangeExtension($Path, '.skany.jsonl')
            [IO.File]::AppendAllText($archive, ([Environment]::NewLine + ($scans -join [Environment]::NewLine) +
                [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
            Limit-ObservationScans $archive
        }
        return $catalog
    }
    finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}

function Write-ObservationQueue($Queue, $Stop, [string]$Path) {
    $pending = [Collections.Generic.List[object]]::new()
    do {
        $record = $null
        while ($Queue.TryDequeue([ref]$record)) { $pending.Add($record) }
        if ($pending.Count) {
            try {
                if (Save-MenuObservations $Path $pending 400) {
                    $pending.Clear()
                    [Console]::WriteLine('{"Type":"Observations"}')
                } elseif ($Stop.IsCancellationRequested) { throw 'Inny proces zajmuje plik obserwacji.' }
            } catch {
                $warning = [pscustomobject]@{ Type = 'ObservationWarning'; Message = $_.Exception.Message }
                [Console]::WriteLine(($warning | ConvertTo-Json -Compress))
                if (!$Stop.IsCancellationRequested) { $null = $Stop.Token.WaitHandle.WaitOne(900) }
            }
        }
        if (!$Stop.IsCancellationRequested) { $null = $Stop.Token.WaitHandle.WaitOne(220) }
    } while (!$Stop.IsCancellationRequested -or !$Queue.IsEmpty)
}

function Read-VisibleMenu($Events, $ObservationQueue, [switch]$Stream) {
    $monitor = $null -ne $Events -or $Stream
    Add-Type -AssemblyName WindowsBase, UIAutomationTypes, UIAutomationClient, Accessibility
    if (!('ContextMenuReader.NativeWindows' -as [type])) {
        $references = @('System.dll', 'System.Drawing.dll', [Accessibility.IAccessible].Assembly.Location)
        Add-Type -Namespace ContextMenuReader -Name NativeWindows -ReferencedAssemblies $references -MemberDefinition @'
    public struct Point { public int X; public int Y; }
    private struct Rect { public int Left, Top, Right, Bottom; }
    private struct MenuBarInfo
    {
        public int Size;
        public Rect Bounds;
        public IntPtr Menu, SubmenuWindow;
        public int FocusFlags;
    }
    private struct MenuItemInfo
    {
        public uint Size, Mask, Type, State, Id;
        public IntPtr Submenu, CheckedBitmap, UncheckedBitmap, ItemData, Text;
        public uint TextLength;
        public IntPtr Bitmap;
    }

    public sealed class MenuItem
    {
        public string Name { get; set; }
        public bool Separator { get; set; }
        public IntPtr SubmenuHandle { get; set; }
        public bool Submenu { get { return SubmenuHandle != IntPtr.Zero; } }
        public bool Enabled { get; set; }
        public MenuItem[] Children { get; set; }
    }

    public sealed class ClassicPopup
    {
        public IntPtr Window { get; set; }
        public MenuItem[] Layout { get; set; }
    }

    private delegate bool EnumWindowCallback(IntPtr window, IntPtr data);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern bool GetPhysicalCursorPos(out Point point);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr GetAncestor(IntPtr window, uint flags);

    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern IntPtr FindWindowEx(IntPtr parent, IntPtr after, string className, string title);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern short GetAsyncKeyState(int key);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int index);

    public static bool ContextButtonDown()
    {
        return (GetAsyncKeyState(GetSystemMetrics(23) == 0 ? 2 : 1) & 0x8000) != 0;
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out int processId);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowCallback callback, IntPtr data);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr window, EnumWindowCallback callback, IntPtr data);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr window);

    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int GetClassName(IntPtr window, System.Text.StringBuilder name, int capacity);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetMenuBarInfo(IntPtr window, int objectId, int itemId, ref MenuBarInfo info);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern int GetMenuItemCount(IntPtr menu);

    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern int GetMenuString(IntPtr menu, uint position, System.Text.StringBuilder text, int limit, uint flags);

    [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
    private static extern bool GetMenuItemInfo(IntPtr menu, uint position, bool byPosition, ref MenuItemInfo info);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool GetWindowRect(IntPtr window, out Rect bounds);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr SetThreadDpiAwarenessContext(IntPtr context);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern IntPtr WindowFromPhysicalPoint(Point point);

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool IsChild(IntPtr parent, IntPtr child);

    [System.Runtime.InteropServices.DllImport("oleacc.dll")]
    private static extern int AccessibleObjectFromPoint(Point point,
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Interface)] out Accessibility.IAccessible accessible,
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Struct)] out object child);

    [System.Runtime.InteropServices.DllImport("oleacc.dll")]
    private static extern int AccessibleObjectFromWindow(IntPtr window, uint objectId, ref Guid interfaceId,
        [System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Interface)] out Accessibility.IAccessible accessible);

    [System.Runtime.InteropServices.DllImport("dwmapi.dll")]
    private static extern int DwmGetWindowAttribute(IntPtr window, int attribute, out Rect bounds, int size);

    public static int ProcessId(IntPtr window)
    {
        int processId;
        GetWindowThreadProcessId(window, out processId);
        return processId;
    }

    public static string ClassName(IntPtr window)
    {
        var name = new System.Text.StringBuilder(256);
        GetClassName(window, name, name.Capacity);
        return name.ToString();
    }

    public static IntPtr DesktopHostFor(IntPtr window)
    {
        IntPtr root = GetAncestor(window, 3); // GA_ROOTOWNER includes a popup's owner.
        if (root == IntPtr.Zero) return IntPtr.Zero;
        if (root == GetShellWindow()) return root;

        string className = ClassName(root);
        if (className != "WorkerW" && className != "Progman") return IntPtr.Zero;
        return FindWindowEx(root, IntPtr.Zero, "SHELLDLL_DefView", null) != IntPtr.Zero ? root : IntPtr.Zero;
    }

    public static IntPtr DesktopHostAtCursor()
    {
        Point cursor;
        return GetPhysicalCursorPos(out cursor) ? DesktopHostFor(WindowFromPhysicalPoint(cursor)) : IntPtr.Zero;
    }

    public static string DesktopItemAtPoint(Point cursor)
    {
        if (DesktopHostFor(WindowFromPhysicalPoint(cursor)) == IntPtr.Zero) return null;
        try
        {
            Accessibility.IAccessible accessible;
            object child;
            if (AccessibleObjectFromPoint(cursor, out accessible, out child) != 0 || accessible == null) return null;
            return object.Equals(accessible.get_accRole(child), 0x22) ? accessible.get_accName(child) : null;
        }
        catch (System.Runtime.InteropServices.COMException) { return null; }
    }

    public static string SelectedDesktopItem(IntPtr desktopHost)
    {
        var view = FindWindowEx(desktopHost, IntPtr.Zero, "SHELLDLL_DefView", null);
        if (view == IntPtr.Zero) return null;
        var list = FindWindowEx(view, IntPtr.Zero, "SysListView32", null);
        if (list == IntPtr.Zero) return null;
        try
        {
            Guid iid = typeof(Accessibility.IAccessible).GUID;
            Accessibility.IAccessible accessible;
            const uint ObjectIdClient = 0xFFFFFFFC;
            if (AccessibleObjectFromWindow(list, ObjectIdClient, ref iid, out accessible) != 0 || accessible == null) return null;
            object selected = accessible.accSelection;
            var child = selected as Accessibility.IAccessible;
            if (child != null) return child.get_accName(0);
            return selected is int && (int)selected > 0 ? accessible.get_accName(selected) : null;
        }
        catch (System.Runtime.InteropServices.COMException) { return null; }
    }

    public static IntPtr RootOwner(IntPtr window)
    {
        return GetAncestor(window, 3);
    }

    public static IntPtr[] MenuWindows(IntPtr foreground, int processId, string[] menuClasses)
    {
        var windows = new System.Collections.Generic.List<IntPtr>();
        EnumWindowCallback collect = delegate(IntPtr window, IntPtr data)
        {
            if (IsWindowVisible(window) && ProcessId(window) == processId &&
                Array.IndexOf(menuClasses, ClassName(window)) >= 0)
                windows.Add(window);
            return true;
        };
        EnumWindows(collect, IntPtr.Zero);
        EnumChildWindows(foreground, collect, IntPtr.Zero);
        return windows.ToArray();
    }

    private static IntPtr ClassicMenuHandle(IntPtr window)
    {
        var info = new MenuBarInfo { Size = System.Runtime.InteropServices.Marshal.SizeOf(typeof(MenuBarInfo)) };
        return GetMenuBarInfo(window, -4, 0, ref info) ? info.Menu : IntPtr.Zero;
    }

    public static ClassicPopup ReadClassicPopup(IntPtr[] windows)
    {
        if (windows.Length == 0 || ClassName(windows[0]) != "#32768") return null;
        var first = ClassicMenuHandle(windows[0]);
        if (first == IntPtr.Zero) return null;

        var menus = new System.Collections.Generic.Dictionary<IntPtr, ClassicPopup>();
        foreach (var window in windows)
        {
            if (ClassName(window) != "#32768") continue;
            var handle = window == windows[0] ? first : ClassicMenuHandle(window);
            if (handle != IntPtr.Zero && !menus.ContainsKey(handle))
                menus.Add(handle, new ClassicPopup { Window = window, Layout = MenuLayout(handle) });
        }

        var parents = new System.Collections.Generic.Dictionary<IntPtr, IntPtr>();
        foreach (var menu in menus)
        {
            foreach (var item in menu.Value.Layout)
            {
                ClassicPopup child;
                if (menus.TryGetValue(item.SubmenuHandle, out child))
                {
                    item.Children = child.Layout;
                    parents[item.SubmenuHandle] = menu.Key;
                }
            }
        }
        IntPtr root = first, parent;
        while (parents.TryGetValue(root, out parent)) root = parent;
        return menus[root];
    }

    public static MenuItem[] MenuLayout(IntPtr menu)
    {
        var items = new System.Collections.Generic.List<MenuItem>();
        var text = new System.Text.StringBuilder(2048);
        int count = GetMenuItemCount(menu);
        uint size = (uint)System.Runtime.InteropServices.Marshal.SizeOf(typeof(MenuItemInfo));
        for (uint position = 0; position < count; position++)
        {
            var info = new MenuItemInfo { Size = size, Mask = 0x105 }; // MIIM_FTYPE | MIIM_SUBMENU | MIIM_STATE
            if (!GetMenuItemInfo(menu, position, true, ref info)) continue;
            if ((info.Type & 0x800) != 0)
            {
                items.Add(new MenuItem { Separator = true });
                continue;
            }
            text.Clear();
            if (GetMenuString(menu, position, text, text.Capacity, 0x400) <= 0) continue;
            string label = text.ToString().Split('\t')[0];
            label = System.Text.RegularExpressions.Regex.Replace(label, "(&&)|&", "$1").Replace("&&", "&").Trim();
            if (label.Length != 0)
                items.Add(new MenuItem { Name = label, SubmenuHandle = info.Submenu, Enabled = (info.State & 3) == 0 });
        }
        return items.ToArray();
    }

    public static byte[] CapturePopup(IntPtr window)
    {
        IntPtr previousContext = SetThreadDpiAwarenessContext(new IntPtr(-4));
        try
        {
            Rect bounds;
            if (!IsWindowVisible(window)) return null;
            if (DwmGetWindowAttribute(window, 9, out bounds, System.Runtime.InteropServices.Marshal.SizeOf(typeof(Rect))) != 0 &&
                !GetWindowRect(window, out bounds)) return null;
            int width = bounds.Right - bounds.Left;
            int height = bounds.Bottom - bounds.Top;
            if (width < 45 || height < 20 || width > 1200 || height > 1800) return null;
            var center = new Point { X = bounds.Left + width / 2, Y = bounds.Top + height / 2 };
            IntPtr hit = WindowFromPhysicalPoint(center);
            if (hit != window && !IsChild(window, hit)) return null;

            using (var bitmap = new System.Drawing.Bitmap(width, height))
            using (var graphics = System.Drawing.Graphics.FromImage(bitmap))
            using (var stream = new System.IO.MemoryStream())
            {
                graphics.CopyFromScreen(bounds.Left, bounds.Top, 0, 0, bitmap.Size);
                bitmap.Save(stream, System.Drawing.Imaging.ImageFormat.Png);
                return stream.ToArray();
            }
        }
        finally
        {
            if (previousContext != IntPtr.Zero) SetThreadDpiAwarenessContext(previousContext);
        }
    }
'@
    }

    $walker = [Windows.Automation.TreeWalker]::RawViewWalker
    $popupClasses = @('#32768', 'Xaml_WindowedPopupClass', 'Microsoft.UI.Content.PopupWindowSiteBridge')
    $explorerClasses = @('CabinetWClass', 'ExploreWClass') + $popupClasses
    $types = @(
        [Windows.Automation.ControlType]::MenuItem
        [Windows.Automation.ControlType]::Button
        [Windows.Automation.ControlType]::SplitButton
    )
    $property = [Windows.Automation.AutomationElement]::ControlTypeProperty
    $conditions = [Windows.Automation.Condition[]]@(
        foreach ($type in ($types + [Windows.Automation.ControlType]::Separator)) {
            [Windows.Automation.PropertyCondition]::new($property, $type)
        }
    )
    $itemCondition = [Windows.Automation.OrCondition]::new($conditions)
    if ($Stream) { [Console]::WriteLine('{"Type":"Ready"}') }
    $elapsed = [Diagnostics.Stopwatch]::StartNew()
    $shell = $null
    $wasDown = $false
    $hit = $null
    $target = $null
    $targetWindow = [IntPtr]::Zero
    $targetIsDesktop = $false
    $selectionTried = $false
    $selectionFallbackTried = $false
    $locationName = $null
    $clickedAt = -1
    $scanDue = 0
    $lastSignature = ''
    $previousPopup = [IntPtr]::Zero
    $popupDetectedAt = 0
    $menuImage = $null
    $scanId = $null
    $scanLayout = @()
    $lastObservationSignature = ''
    do {
        if ($StopPath -and [IO.File]::Exists($StopPath)) { break }
        $window = [ContextMenuReader.NativeWindows]::GetForegroundWindow()
        $windowClass = [ContextMenuReader.NativeWindows]::ClassName($window)
        $desktopHost = [ContextMenuReader.NativeWindows]::DesktopHostFor($window)
        if ($desktopHost -eq [IntPtr]::Zero -and $windowClass -notin $explorerClasses) {
            if ([ContextMenuReader.NativeWindows]::ContextButtonDown()) {
                $desktopHost = [ContextMenuReader.NativeWindows]::DesktopHostAtCursor()
            } elseif ($targetIsDesktop -and ($wasDown -or
                ($clickedAt -ge 0 -and $elapsed.ElapsedMilliseconds - $clickedAt -lt 1000))) {
                $desktopHost = $targetWindow
            }
            if ($desktopHost -ne [IntPtr]::Zero) {
                $window = $desktopHost
                $windowClass = [ContextMenuReader.NativeWindows]::ClassName($window)
            }
        }
        $isDesktop = $desktopHost -ne [IntPtr]::Zero
        if ($isDesktop -or $windowClass -in $explorerClasses) {
            $processId = [ContextMenuReader.NativeWindows]::ProcessId($window)
            $process = Get-Process -Id $processId -ErrorAction SilentlyContinue
            if ($process.ProcessName -eq 'explorer') {
                try {
                    if ($monitor) {
                        if ($windowClass -notin $popupClasses -and $targetWindow -ne $window) {
                            $hit = $null
                            $target = $null
                            $targetIsDesktop = $false
                            $clickedAt = -1
                            $selectionTried = $false
                            $selectionFallbackTried = $false
                            $locationName = $null
                            $targetWindow = $window
                            $scanId = $null
                        }
                        $down = [ContextMenuReader.NativeWindows]::ContextButtonDown()
                        if ($down -and !$wasDown -and $windowClass -notin $popupClasses) {
                            $hit = Get-ExplorerHit $processId $walker $isDesktop
                            $target = $null
                            $targetWindow = $window
                            $targetIsDesktop = $isDesktop
                            $clickedAt = -1
                            $selectionTried = $false
                            $selectionFallbackTried = $false
                            $locationName = $null
                            $lastSignature = ''
                            $previousPopup = [IntPtr]::Zero
                            $menuImage = $null
                            $scanId = $null
                        }
                        $released = !$down -and $wasDown
                        if ($released -and ($hit -or $targetIsDesktop)) { $clickedAt = $elapsed.ElapsedMilliseconds }
                        $wasDown = $down
                        if ($down -or (!$released -and $elapsed.ElapsedMilliseconds -lt $scanDue)) {
                            Start-Sleep -Milliseconds 30
                            continue
                        }
                        $scanDue = $elapsed.ElapsedMilliseconds + 75
                    }
                    $menuWindows = [ContextMenuReader.NativeWindows]::MenuWindows($window, $processId, $popupClasses)
                    $popup = if ($menuWindows.Count) { $menuWindows[0] } else { [IntPtr]::Zero }
                    $nativeLayout = @()
                    $classic = [ContextMenuReader.NativeWindows]::ReadClassicPopup($menuWindows)
                    if ($classic) {
                        $popup = $classic.Window
                        $nativeLayout = $classic.Layout
                    }
                    $accessibleLayout = @()
                    try {
                        $roots = @(
                            if ($popup -ne [IntPtr]::Zero) {
                                [Windows.Automation.AutomationElement]::FromHandle($popup)
                            } else {
                                $focused = [Windows.Automation.AutomationElement]::FocusedElement
                                Find-MenuAncestor $focused $processId $walker $popupClasses
                                $cursor = [ContextMenuReader.NativeWindows+Point]::new()
                                if ([ContextMenuReader.NativeWindows]::GetPhysicalCursorPos([ref]$cursor)) {
                                    $point = [Windows.Point]::new($cursor.X, $cursor.Y)
                                    $underCursor = [Windows.Automation.AutomationElement]::FromPoint($point)
                                    Find-MenuAncestor $underCursor $processId $walker $popupClasses
                                }
                            }
                        )
                        foreach ($root in $roots) {
                            try {
                                $accessibleLayout = @(Get-VisibleMenuItems $root $walker $itemCondition $types)
                                if ($accessibleLayout.Count) { break }
                            }
                            catch [Windows.Automation.ElementNotAvailableException], [Runtime.InteropServices.COMException] { continue }
                        }
                    }
                    catch [Windows.Automation.ElementNotAvailableException], [Runtime.InteropServices.COMException] {
                        # The classic menu can still provide labels if its accessibility element has vanished.
                    }
                    $nativeNames = @($nativeLayout | Where-Object { !$_.Separator } | ForEach-Object Name)
                    $accessibleNames = @($accessibleLayout | Where-Object { !$_.Separator } | ForEach-Object Name)
                    $names = @(Merge-VisibleMenuNames $nativeNames $accessibleNames)

                    if (!$monitor -and $names.Count) { return $names }
                    if (!$monitor) { Start-Sleep -Milliseconds 150; continue }

                    if ($popup -ne $previousPopup) {
                        if ($popup -eq [IntPtr]::Zero -and !$names.Count) {
                            $hit = $null
                            $target = $null
                            $selectionTried = $false
                            $selectionFallbackTried = $false
                        }
                        $previousPopup = $popup
                        $popupDetectedAt = $elapsed.ElapsedMilliseconds
                        $menuImage = $null
                        $lastSignature = ''
                    }
                    if ($popup -ne [IntPtr]::Zero -and !$menuImage -and $elapsed.ElapsedMilliseconds - $popupDetectedAt -ge 120) {
                        try { $menuImage = [ContextMenuReader.NativeWindows]::CapturePopup($popup) }
                        catch { $menuImage = $null }
                    }
                    $sinceClick = if ($clickedAt -ge 0) { $elapsed.ElapsedMilliseconds - $clickedAt } else { -1 }
                    if (!$names.Count -and !$menuImage -and $sinceClick -gt 1800) {
                        $hit = $null
                        $target = $null
                        $lastSignature = ''
                    }
                    $hasMenu = $names.Count -or $menuImage
                    $readFailed = !$hasMenu -and (
                        (($hit -or $targetIsDesktop) -and $sinceClick -ge 800 -and $sinceClick -lt 1800) -or
                        $popup -ne [IntPtr]::Zero
                    )
                    $desktopContext = $isDesktop -or ($targetIsDesktop -and $windowClass -in $popupClasses)
                    if (($hasMenu -or $readFailed) -and $hit.Kind -in 'Item', 'Navigation' -and !$selectionTried) {
                        $selectionTried = $true
                        try {
                            if (!$shell) { $shell = New-Object -ComObject Shell.Application }
                            $target = Get-ShellMenuTarget $shell $targetWindow $hit $targetIsDesktop
                        }
                        catch {
                            # Leave the menu available even if the Explorer selection cannot be read.
                        }
                    }
                    if (!$target -and !$selectionFallbackTried -and (Test-ItemMenu $names)) {
                        $selectionFallbackTried = $true
                        try {
                            if (!$shell) { $shell = New-Object -ComObject Shell.Application }
                            if ($desktopContext) {
                                $hostWindow = if ($isDesktop) { $desktopHost } else { $targetWindow }
                                $selectedName = [ContextMenuReader.NativeWindows]::SelectedDesktopItem($hostWindow)
                                if ($selectedName) {
                                    $selectedHit = [pscustomobject]@{ Kind = 'Item'; Name = $selectedName }
                                    $target = Get-ShellMenuTarget $shell $hostWindow $selectedHit $true
                                }
                            } else {
                                $owner = [ContextMenuReader.NativeWindows]::RootOwner($window)
                                $viewWindow = if ($targetWindow -ne [IntPtr]::Zero) { $targetWindow } else { $owner }
                                $target = Get-ExplorerSelection $shell $viewWindow ''
                            }
                        }
                        catch {
                            # The menu remains readable when the selection is unavailable.
                        }
                    }
                    if (!$hasMenu -and !$readFailed) {
                        if ($popup -eq [IntPtr]::Zero) {
                            $scanId = $null
                            $lastSignature = ''
                        }
                        if (!$hit) { $lastSignature = '' }
                        Start-Sleep -Milliseconds 30
                        continue
                    }

                    $kind = Get-MenuTargetKind $target $hit $desktopContext $names
                    if ($kind -eq 'Tło folderu' -and $names.Count -and $null -eq $locationName) {
                        $locationName = ''
                        try {
                            if (!$shell) { $shell = New-Object -ComObject Shell.Application }
                            $locationName = [string](Get-ExplorerLocationName $shell $targetWindow)
                        }
                        catch {
                            # Leave the background menu available if the current folder cannot be named.
                        }
                    }
                    $targetName = if ($kind -eq 'Kosz systemowy' -and (!$target -or $target.Path -notmatch '645FF040-5081-101B-9F08-00AA002F954E')) {
                        'Kosz'
                    } elseif ($target) { $target.Name } elseif ($kind -eq 'Tło folderu') { $locationName } else { $hit.Name }
                    $targetPath = if ($target -and $kind -in 'Plik','Folder') { [string]$target.Path } else { '' }
                    if ($kind -eq 'Folder' -and $scanId -and $targetPath -eq $lastFolderPath -and $lastFolderGroup) {
                        $group = $lastFolderGroup
                    } else {
                        $group = Get-ObservationGroup $kind $targetPath
                        $lastFolderPath = $targetPath
                        $lastFolderGroup = if ($kind -eq 'Folder') { $group }
                    }
                    $layout = @(Get-CapturedMenuLayout $names $nativeLayout $accessibleLayout)
                    $layoutSignature = ConvertTo-Json -InputObject $layout -Depth 100 -Compress
                    $signature = "$group|$targetName|$([bool]$menuImage)|$readFailed|$layoutSignature"
                    $detectedMenu = $hasMenu -or $popup -ne [IntPtr]::Zero
                    if ($detectedMenu -and !$scanId) {
                        $scanId = [guid]::NewGuid().ToString()
                        $scanLayout = @()
                        $lastObservationSignature = ''
                        $lastSignature = ''
                    }
                    if ($signature -cne $lastSignature) {
                        $capture = [pscustomobject]@{
                            Kind = $kind; Name = $targetName; Items = $names; Image = $menuImage; Layout = $layout
                        }
                        $observationStatus = if ($names.Count) { 'Odczytano' } elseif ($menuImage) { 'Tylko obraz' } else { 'Brak nazw' }
                        $observationSignature = "$group|$targetName|$observationStatus|$layoutSignature"
                        if ($scanId -and $detectedMenu -and $null -ne $ObservationQueue -and
                            $observationSignature -cne $lastObservationSignature) {
                            $at = [datetimeoffset]::Now.ToString('o')
                            if ($names.Count) { $scanLayout = @(Merge-ObservedLayout $scanLayout $layout $at) }
                            $observation = [pscustomobject]@{
                                ScanId = $scanId; Group = $group; Items = $names; TargetName = $targetName
                                At = $at; Status = $observationStatus; Layout = @(if ($names.Count) { $scanLayout })
                            }
                            $ObservationQueue.Enqueue($observation)
                            $lastObservationSignature = $observationSignature
                        }
                        if ($Stream) {
                            $message = [pscustomobject]@{
                                Type = 'Menu'; Group = $group; Name = $targetName; Items = $capture.Items; Layout = $layout
                                Image = if ($menuImage) { [Convert]::ToBase64String($menuImage) } else { '' }
                            }
                            [Console]::WriteLine(($message | ConvertTo-Json -Depth 100 -Compress))
                        } else {
                            $Events[$kind] = $capture
                            $Events['Ostatnie menu'] = $capture
                        }
                        $lastSignature = $signature
                    }
                }
                catch [Windows.Automation.ElementNotAvailableException], [Runtime.InteropServices.COMException] {
                    # The menu can close or move while the accessibility tree is being read.
                }
            }
        } else {
            $wasDown = $false
            $hit = $null
            $target = $null
            $targetIsDesktop = $false
            $targetWindow = [IntPtr]::Zero
            $selectionTried = $false
            $selectionFallbackTried = $false
            $locationName = $null
            $clickedAt = -1
            $lastSignature = ''
            $previousPopup = [IntPtr]::Zero
            $menuImage = $null
            $scanId = $null
        }
        Start-Sleep -Milliseconds 25
    } while ($monitor -or $elapsed.Elapsed.TotalSeconds -lt 20)
}

if ($Mode -eq 'ReadMenu') {
    Read-VisibleMenu $MenuEvents $Observations
    return
}
if ($Mode -eq 'WriteObservations') {
    Write-ObservationQueue $Observations $ObservationStop $ObservationPath
    return
}
if ($Mode -eq 'MenuStream') {
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
    if (!$ObservationPath) {
        Read-VisibleMenu $null $null -Stream
        return
    }
    $queue = [Collections.Concurrent.ConcurrentQueue[object]]::new()
    $signal = [Threading.CancellationTokenSource]::new()
    $writer = [PowerShell]::Create()
    $null = $writer.AddCommand($PSCommandPath).AddParameter('Mode', 'WriteObservations').
        AddParameter('Observations', $queue).AddParameter('ObservationStop', $signal).
        AddParameter('ObservationPath', $ObservationPath)
    $writing = $writer.BeginInvoke()
    try { Read-VisibleMenu $null $queue -Stream }
    finally {
        $signal.Cancel()
        try { $null = $writer.EndInvoke($writing) }
        finally {
            $writer.Dispose()
            $signal.Dispose()
        }
    }
    return
}

if ($Mode -eq 'Scan') {
    Read-Registrations (Convert-Extension $Extension)
    return
}

if ($Mode -eq 'Capture') {
    if (!$OutputPath) { throw 'W trybie Capture podaj -OutputPath.' }
    Read-Registrations (Convert-Extension $Extension) | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $OutputPath -Encoding UTF8
    return
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[Windows.Forms.Application]::EnableVisualStyles()

$form = [Windows.Forms.Form]::new()
$form.Text = 'Porównywarka menu kontekstowego'
$form.Font = [Drawing.Font]::new('Segoe UI', 10)
$form.MinimumSize = [Drawing.Size]::new(860, 540)
$form.Size = [Drawing.Size]::new(1180, 720)
$form.StartPosition = 'CenterScreen'

$tabs = [Windows.Forms.TabControl]::new()
$tabs.Dock = 'Fill'
$form.Controls.Add($tabs)
$catalogPage = [Windows.Forms.TabPage]::new('Rejestracje menu')
$observedPage = [Windows.Forms.TabPage]::new('Katalog obserwacji')
$changesPage = [Windows.Forms.TabPage]::new('Zmiany')
$menuPage = [Windows.Forms.TabPage]::new('Menu PPM')
$registryPage = [Windows.Forms.TabPage]::new('Rejestr i monitorowanie')
$tabs.TabPages.AddRange([Windows.Forms.TabPage[]]@($menuPage, $observedPage, $changesPage, $catalogPage, $registryPage))
$tabs.SelectedTab = $menuPage

$changesLayout = [Windows.Forms.TableLayoutPanel]::new()
$changesLayout.Dock = 'Fill'
$changesLayout.Padding = [Windows.Forms.Padding]::new(12)
$changesLayout.ColumnCount = 1
$changesLayout.RowCount = 4
$null = $changesLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $changesLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $changesLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 65))
$null = $changesLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 35))
$changesPage.Controls.Add($changesLayout)

$changesPicker = [Windows.Forms.ComboBox]::new()
$changesPicker.Width = 405
$changesPicker.DropDownStyle = 'DropDownList'
$changesPicker.AccessibleName = 'Wykryte zmiany według daty i zakresu'
$changesLayout.Controls.Add($changesPicker, 0, 0)
$changesStatus = [Windows.Forms.Label]::new()
$changesStatus.AutoSize = $true
$changesStatus.Margin = [Windows.Forms.Padding]::new(3, 5, 3, 8)
$changesStatus.Text = 'Brak wykrytych zmian rejestracji menu.'
$changesLayout.Controls.Add($changesStatus, 0, 1)

$changesGrid = [Windows.Forms.DataGridView]::new()
$changesGrid.Dock = 'Fill'
$changesGrid.ReadOnly = $true
$changesGrid.AllowUserToAddRows = $false
$changesGrid.AllowUserToDeleteRows = $false
$changesGrid.RowHeadersVisible = $false
$changesGrid.SelectionMode = 'FullRowSelect'
$changesGrid.MultiSelect = $false
$changesGrid.AutoSizeColumnsMode = 'Fill'
$changesGrid.BackgroundColor = [Drawing.Color]::White
$changesGrid.AlternatingRowsDefaultCellStyle.BackColor = [Drawing.Color]::FromArgb(242, 246, 250)
foreach ($column in ([ordered]@{'Zmiana'=22; 'Nazwa'=48; 'Zakres wpisu'=30}).GetEnumerator()) {
    $index = $changesGrid.Columns.Add($column.Key, $column.Key)
    $changesGrid.Columns[$index].FillWeight = $column.Value
}
$changesLayout.Controls.Add($changesGrid, 0, 2)

$changesDetails = [Windows.Forms.TextBox]::new()
$changesDetails.Dock = 'Fill'
$changesDetails.ReadOnly = $true
$changesDetails.Multiline = $true
$changesDetails.ScrollBars = 'Both'
$changesDetails.WordWrap = $false
$changesLayout.Controls.Add($changesDetails, 0, 3)

$observedLayout = [Windows.Forms.TableLayoutPanel]::new()
$observedLayout.Dock = 'Fill'
$observedLayout.Padding = [Windows.Forms.Padding]::new(12)
$observedLayout.ColumnCount = 2
$observedLayout.RowCount = 3
$null = $observedLayout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Absolute', 206))
$null = $observedLayout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
$null = $observedLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $observedLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $observedLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
$observedPage.Controls.Add($observedLayout)

$observedCategory = [Windows.Forms.ListBox]::new()
$observedCategory.Dock = 'Fill'
$observedCategory.AccessibleName = 'Kategorie obserwowanych menu'
$observedLayout.Controls.Add($observedCategory, 0, 0)
$observedLayout.SetRowSpan($observedCategory, 3)

$observedLatest = [Windows.Forms.CheckBox]::new()
$observedLatest.Text = 'Pokaż ostatni odczyt w kolejności menu'
$observedLatest.AutoSize = $true
$observedLayout.Controls.Add($observedLatest, 1, 0)

$observedStatus = [Windows.Forms.Label]::new()
$observedStatus.AutoSize = $true
$observedStatus.Margin = [Windows.Forms.Padding]::new(3, 5, 3, 8)
$observedStatus.Text = 'Kliknij prawym przyciskiem plik albo folder w Eksploratorze, aby dodać pierwsze akcje.'
$observedLayout.Controls.Add($observedStatus, 1, 1)

$observedGrid = [Windows.Forms.DataGridView]::new()
$observedGrid.Dock = 'Fill'
$observedGrid.ReadOnly = $true
$observedGrid.AllowUserToAddRows = $false
$observedGrid.AllowUserToDeleteRows = $false
$observedGrid.RowHeadersVisible = $false
$observedGrid.SelectionMode = 'FullRowSelect'
$observedGrid.MultiSelect = $false
$observedGrid.AutoSizeColumnsMode = 'Fill'
$observedGrid.BackgroundColor = [Drawing.Color]::White
$observedGrid.AlternatingRowsDefaultCellStyle.BackColor = [Drawing.Color]::FromArgb(242, 246, 250)
foreach ($column in ([ordered]@{'Akcja'=62; 'Ostatnio widziana'=23; 'Maks. w jednym menu'=15}).GetEnumerator()) {
    $index = $observedGrid.Columns.Add($column.Key, $column.Key)
    $observedGrid.Columns[$index].FillWeight = $column.Value
}
$observedLayout.Controls.Add($observedGrid, 1, 2)

$catalogLayout = [Windows.Forms.TableLayoutPanel]::new()
$catalogLayout.Dock = 'Fill'
$catalogLayout.Padding = [Windows.Forms.Padding]::new(12)
$catalogLayout.ColumnCount = 2
$catalogLayout.RowCount = 4
$null = $catalogLayout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Absolute', 206))
$null = $catalogLayout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
$null = $catalogLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $catalogLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $catalogLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
$null = $catalogLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Absolute', 92))
$catalogPage.Controls.Add($catalogLayout)

$catalogCategories = [Windows.Forms.ListBox]::new()
$catalogCategories.Dock = 'Fill'
$catalogCategories.Items.AddRange([object[]](@($menuScopes.Keys) + 'Typy plików'))
$catalogCategories.SelectedIndex = 0
$catalogLayout.Controls.Add($catalogCategories, 0, 0)
$catalogLayout.SetRowSpan($catalogCategories, 4)

$catalogBar = [Windows.Forms.FlowLayoutPanel]::new()
$catalogBar.Dock = 'Fill'
$catalogBar.AutoSize = $true
$catalogRefresh = [Windows.Forms.Button]::new()
$catalogRefresh.Text = 'Odśwież katalog'
$catalogRefresh.AutoSize = $true
$catalogBar.Controls.Add($catalogRefresh)
$catalogTypes = [Windows.Forms.ComboBox]::new()
$catalogTypes.DropDownStyle = 'DropDownList'
$catalogTypes.AccessibleName = 'Rozszerzenie pliku'
$catalogTypes.Width = 140
$catalogTypes.Visible = $false
$catalogBar.Controls.Add($catalogTypes)
$catalogLayout.Controls.Add($catalogBar, 1, 0)

$catalogStatus = [Windows.Forms.Label]::new()
$catalogStatus.AutoSize = $true
$catalogStatus.Margin = [Windows.Forms.Padding]::new(3, 5, 3, 8)
$catalogStatus.Text = 'Odczytuję katalog menu…'
$catalogLayout.Controls.Add($catalogStatus, 1, 1)

$catalogGrid = [Windows.Forms.DataGridView]::new()
$catalogGrid.Dock = 'Fill'
$catalogGrid.ReadOnly = $true
$catalogGrid.AllowUserToAddRows = $false
$catalogGrid.AllowUserToDeleteRows = $false
$catalogGrid.RowHeadersVisible = $false
$catalogGrid.SelectionMode = 'FullRowSelect'
$catalogGrid.MultiSelect = $false
$catalogGrid.AutoSizeColumnsMode = 'Fill'
$catalogGrid.BackgroundColor = [Drawing.Color]::White
$catalogGrid.AlternatingRowsDefaultCellStyle.BackColor = [Drawing.Color]::FromArgb(242, 246, 250)
foreach ($column in ([ordered]@{'Nazwa'=55; 'Stan'=24; 'Rodzaj'=21}).GetEnumerator()) {
    $index = $catalogGrid.Columns.Add($column.Key, $column.Key)
    $catalogGrid.Columns[$index].FillWeight = $column.Value
}
$catalogLayout.Controls.Add($catalogGrid, 1, 2)

$catalogDetails = [Windows.Forms.TextBox]::new()
$catalogDetails.Dock = 'Fill'
$catalogDetails.ReadOnly = $true
$catalogDetails.Multiline = $true
$catalogDetails.ScrollBars = 'Both'
$catalogDetails.WordWrap = $false
$catalogLayout.Controls.Add($catalogDetails, 1, 3)
$catalogGrid.Add_SelectionChanged({
    $row = if ($catalogGrid.SelectedRows.Count) { $catalogGrid.SelectedRows[0].Tag }
    $catalogDetails.Text = if ($row) {
        "Źródło: $($row.Source)`r`nPolecenie lub biblioteka: $($row.Target)"
    } else { '' }
})

$menuLayout = [Windows.Forms.TableLayoutPanel]::new()
$menuLayout.Dock = 'Fill'
$menuLayout.Padding = [Windows.Forms.Padding]::new(12)
$menuLayout.ColumnCount = 1
$menuLayout.RowCount = 4
$null = $menuLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $menuLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $menuLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
$null = $menuLayout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100))
$menuPage.Controls.Add($menuLayout)

$menuHelp = [Windows.Forms.Label]::new()
$menuHelp.Text = 'Kliknij prawym przyciskiem w Eksploratorze albo na pulpicie. Lista odświeży się automatycznie.'
$menuHelp.AutoSize = $true
$menuHelp.MaximumSize = [Drawing.Size]::new(740, 0)
$menuLayout.Controls.Add($menuHelp, 0, 0)
$menuChoice = [Windows.Forms.ComboBox]::new()
$menuChoice.DropDownStyle = 'DropDownList'
$menuChoice.Width = 210
$menuChoice.Items.AddRange([object[]]@('Ostatnie menu', 'Plik', 'Folder', 'Tło folderu', 'Pulpit', 'Kosz systemowy', 'Dysk', 'Ten komputer', 'Biblioteki', 'Inne menu'))
$menuChoice.SelectedIndex = 0
$menuLayout.Controls.Add($menuChoice, 0, 1)
$menuStatus = [Windows.Forms.Label]::new()
$menuStatus.Text = 'Czekam na pierwsze menu w Eksploratorze…'
$menuStatus.AutoSize = $true
$menuStatus.Margin = [Windows.Forms.Padding]::new(3, 8, 3, 8)
$menuLayout.Controls.Add($menuStatus, 0, 2)
$menuResult = [Windows.Forms.TableLayoutPanel]::new()
$menuResult.Dock = 'Fill'
$menuResult.ColumnCount = 2
$menuResult.RowCount = 1
$null = $menuResult.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 100))
$null = $menuResult.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent', 0))
$menuLayout.Controls.Add($menuResult, 0, 3)
$menuItems = [Windows.Forms.ListBox]::new()
$menuItems.Dock = 'Fill'
$menuItems.HorizontalScrollbar = $true
$menuResult.Controls.Add($menuItems, 0, 0)
$menuPicture = [Windows.Forms.PictureBox]::new()
$menuPicture.Dock = 'Fill'
$menuPicture.SizeMode = 'Zoom'
$menuPicture.Visible = $false
$menuPicture.AccessibleName = 'Obraz otwartego menu'
$menuResult.Controls.Add($menuPicture, 1, 0)

$layout = [Windows.Forms.TableLayoutPanel]::new()
$layout.Dock = 'Fill'
$layout.Padding = [Windows.Forms.Padding]::new(12)
$layout.RowCount = 5
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize')) | Out-Null
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize')) | Out-Null
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize')) | Out-Null
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent', 100)) | Out-Null
$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize')) | Out-Null
$registryPage.Controls.Add($layout)

$toolbar = [Windows.Forms.FlowLayoutPanel]::new()
$toolbar.AutoSize = $true
$toolbar.Dock = 'Fill'
$layout.Controls.Add($toolbar, 0, 0)
$label = [Windows.Forms.Label]::new()
$label.Text = 'Rozszerzenie pliku (opcjonalne)'
$label.AutoSize = $true
$label.Margin = [Windows.Forms.Padding]::new(3, 8, 3, 3)
$toolbar.Controls.Add($label)
$extensionBox = [Windows.Forms.TextBox]::new()
$extensionBox.Width = 65
$toolbar.Controls.Add($extensionBox)
$buttons = @{}
foreach ($name in 'Odśwież teraz','Aktualny stan','Ostatnie zmiany') {
    $button = [Windows.Forms.Button]::new()
    $button.AutoSize = $true
    $button.Text = $name
    $toolbar.Controls.Add($button)
    $buttons[$name] = $button
}
$fileBar = [Windows.Forms.FlowLayoutPanel]::new()
$fileBar.AutoSize = $true
$fileBar.Dock = 'Fill'
$layout.Controls.Add($fileBar, 0, 1)
$watchBox = [Windows.Forms.CheckBox]::new()
$watchBox.Text = 'Monitoruj i powiadamiaj'
$watchBox.Checked = $true
$watchBox.AutoSize = $true
$watchBox.Margin = [Windows.Forms.Padding]::new(3, 7, 8, 3)
$fileBar.Controls.Add($watchBox)
foreach ($name in 'Zapisz stan','Wybierz zapis bazowy','Porównaj z teraz','Porównaj dwa pliki','Uwagi skanowania') {
    $button = [Windows.Forms.Button]::new()
    $button.AutoSize = $true
    $button.Text = $name
    $fileBar.Controls.Add($button)
    $buttons[$name] = $button
}
$stateLine = [Windows.Forms.Label]::new()
$stateLine.Text = 'Odczyt aktualnego stanu…'
$stateLine.AutoSize = $true
$stateLine.Margin = [Windows.Forms.Padding]::new(3, 6, 3, 8)
$layout.Controls.Add($stateLine, 0, 2)
$split = [Windows.Forms.SplitContainer]::new()
$split.Dock = 'Fill'
$split.Orientation = 'Horizontal'
$layout.Controls.Add($split, 0, 3)
$grid = [Windows.Forms.DataGridView]::new()
$grid.Dock = 'Fill'
$grid.ReadOnly = $true
$grid.AllowUserToAddRows = $false
$grid.RowHeadersVisible = $false
$grid.SelectionMode = 'FullRowSelect'
$grid.MultiSelect = $false
$grid.AutoSizeColumnsMode = 'Fill'
$columns = [ordered]@{'Zmiana'=100; 'Nazwa'=175; 'Typ'=130; 'Zakres'=125; 'Stan'=105; 'Polecenie lub biblioteka'=225}
foreach ($column in $columns.Keys) {
    $index = $grid.Columns.Add($column, $column)
    $grid.Columns[$index].FillWeight = $columns[$column]
}
$grid.Columns['Zmiana'].Visible = $false
$split.Panel1.Controls.Add($grid)
$detailsBox = [Windows.Forms.TextBox]::new()
$detailsBox.Dock = 'Fill'
$detailsBox.Multiline = $true
$detailsBox.ReadOnly = $true
$detailsBox.ScrollBars = 'Both'
$detailsBox.WordWrap = $false
$split.Panel2.Controls.Add($detailsBox)
$footer = [Windows.Forms.Label]::new()
$footer.Text = 'Wynik pokazuje rejestracje. Możesz zaznaczyć wpis, aby zobaczyć jego źródło.'
$footer.AutoSize = $true
$footer.Margin = [Windows.Forms.Padding]::new(3, 8, 3, 4)
$layout.Controls.Add($footer, 0, 4)

function Format-Entry($Entry) {
    "$($Entry.Name)  |  $($Entry.State)$([Environment]::NewLine)Źródło: $($Entry.Source)$([Environment]::NewLine)Polecenie lub biblioteka: $($Entry.Target)$([Environment]::NewLine)$($Entry.Details)"
}

function Show-Rows($Rows, [switch]$ShowChanges) {
    $grid.Columns['Zmiana'].Visible = $ShowChanges.IsPresent
    $grid.Rows.Clear()
    $detailsBox.Clear()
    $grid.SuspendLayout()
    try {
        foreach ($row in $Rows) {
            $entry = if ($row.New) { $row.New } else { $row.Old }
            $index = $grid.Rows.Add([object[]]@($row.Change, $entry.Name, $entry.Kind, $entry.Scope, $entry.State, $entry.Target))
            $grid.Rows[$index].Tag = $row
        }
    }
    finally { $grid.ResumeLayout() }
    $grid.ClearSelection()
}
$grid.Add_SelectionChanged({
    if ($grid.SelectedRows.Count -eq 0) { $detailsBox.Clear(); return }
    $row = $grid.SelectedRows[0].Tag
    if (!$row) { return }
    $parts = @(
        if ($row.Old) { "Przed$([Environment]::NewLine)$(Format-Entry $row.Old)" }
        if ($row.New) { if ($row.Change) { "Po$([Environment]::NewLine)$(Format-Entry $row.New)" } else { Format-Entry $row.New } }
    )
    $detailsBox.Text = $parts -join "$([Environment]::NewLine)$([Environment]::NewLine)"
})

function Select-Json([string]$Title, [switch]$Save) {
    $dialog = if ($Save) { [Windows.Forms.SaveFileDialog]::new() } else { [Windows.Forms.OpenFileDialog]::new() }
    try {
        $dialog.Title = $Title
        $dialog.Filter = 'Zapis stanu (*.json)|*.json'
        if ($Save) { $dialog.FileName = "Menu-$(Get-Date -Format 'yyyy-MM-dd_HHmmss').json" }
        if ($dialog.ShowDialog($form) -eq 'OK') { $dialog.FileName }
    }
    finally { $dialog.Dispose() }
}

function Run-Action([scriptblock]$Action) {
    $form.UseWaitCursor = $true
    try { & $Action }
    catch { [Windows.Forms.MessageBox]::Show($form, $_.Exception.Message, 'Porównywarka menu') | Out-Null }
    finally { $form.UseWaitCursor = $false }
}

function Set-ComparisonBase($Snapshot, [string]$Label, [switch]$KeepExisting) {
    $scope = [string]$Snapshot.Extension
    if (!$KeepExisting -or !$script:comparisonBases.ContainsKey($scope)) {
        $script:comparisonBases[$scope] = [pscustomobject]@{ Snapshot = $Snapshot; Label = $Label }
    }
}

function Format-SnapshotReference($Snapshot, [string]$Label) {
    $parsed = $Snapshot.Generated -as [datetimeoffset]
    $timestamp = if ($parsed) { $parsed.ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss') } else { [string]$Snapshot.Generated }
    if ($Label -and $timestamp) { return "$Label ($timestamp)" }
    if ($Label) { return $Label }
    return $timestamp
}

function Show-Snapshot($Snapshot, [string]$Label) {
    $script:view = 'File'
    $script:scanWarnings = @($Snapshot.Warnings)
    $extensionBox.Text = $Snapshot.Extension
    $count = $Snapshot.Entries.Count
    $shown = Format-SnapshotReference $Snapshot $Label
    $base = $script:comparisonBases[[string]$Snapshot.Extension]
    $stateLine.Text = "Zapis: $shown   |   Wpisy: $count   |   Uwagi: $($script:scanWarnings.Count)"
    Show-Rows @($Snapshot.Entries | ForEach-Object { [pscustomobject]@{ Change = ''; New = $_ } })
    $footer.Text = if ($base) {
        "Baza porównania: $(Format-SnapshotReference $base.Snapshot $base.Label)."
    } else { 'Zapisany stan rejestracji menu.' }
}

function Show-Comparison($Before, $After, [string]$BeforeLabel, [string]$AfterLabel) {
    $changes = @(Compare-Snapshot $Before $After)
    $script:view = 'File'
    $script:scanWarnings = @($Before.Warnings) + @($After.Warnings)
    $beforeReference = Format-SnapshotReference $Before $BeforeLabel
    $afterReference = Format-SnapshotReference $After $AfterLabel
    $stateLine.Text = "Różnice: $($changes.Count)   |   Przed: $beforeReference   |   Po: $afterReference   |   Uwagi: $($script:scanWarnings.Count)"
    Show-Rows -Rows ($changes | Sort-Object Change, @{ Expression = { if ($_.New) { $_.New.Name } else { $_.Old.Name } } }) -ShowChanges
    $footer.Text = if ($changes.Count) { 'Wynik porównania. Zaznacz wpis, aby zobaczyć stan przed i po.' } else { 'Porównane stany są zgodne w odczytanym zakresie.' }
}

$script:comparisonBases = @{}
$script:scanWarnings = @()
$script:live = $null
$script:changeHistory = [Collections.Generic.List[object]]::new()
$script:unwrittenChanges = [Collections.Generic.List[object]]::new()
$script:dataDirectory = if ($env:CONTEXT_MASTER_DATA) {
    [IO.Path]::GetFullPath($env:CONTEXT_MASTER_DATA)
} elseif ([IO.File]::Exists((Join-Path $PSScriptRoot 'ContextManagerApp.py'))) {
    Split-Path -Parent $PSScriptRoot
} else {
    $PSScriptRoot
}
$script:changeHistoryPath = Join-Path $script:dataDirectory 'zmiany.jsonl'
$script:changeWriteError = ''
$script:changeReadError = ''
$script:changeRetryAt = [datetime]::MinValue
$script:unreadChanges = 0
$script:view = 'Live'
$script:pending = $null
$script:worker = $null
$script:pendingScope = ''
$script:nextScan = [DateTime]::MaxValue
$script:splitInitialized = $false
$script:catalogQueued = $null
$script:catalogTypeList = $null
$script:catalogPopulating = $false
$script:catalogSignature = $null
$tray = [Windows.Forms.NotifyIcon]::new()
$tray.Icon = [Drawing.SystemIcons]::Information
$tray.Text = 'Porównywarka menu kontekstowego'
$tray.Visible = $true

function Open-ChangeHistory {
    $form.WindowState = 'Normal'
    $tabs.SelectedTab = $changesPage
    if ($changesPicker.Items.Count) { $changesPicker.SelectedIndex = 0 }
    Clear-UnreadChanges
    $form.Activate()
}
$tray.Add_DoubleClick({ Open-ChangeHistory })
$tray.Add_BalloonTipClicked({ Open-ChangeHistory })

function Format-ChangeBatchLabel($Batch) {
    $time = ([datetimeoffset]$Batch.At).ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss')
    $scope = if ($Batch.Extension) { $Batch.Extension } else { 'Wpisy ogólne' }
    "$time   |   $scope   |   Zmiany: $($Batch.Changes.Count)"
}

function Update-ChangeStatus {
    $index = $changesPicker.SelectedIndex
    $text = if ($index -ge 0 -and $index -lt $script:changeHistory.Count) {
        Format-ChangeBatchLabel $script:changeHistory[$index]
    } else { 'Brak wykrytych zmian rejestracji menu.' }
    $changesStatus.Text = (@($text, $script:changeReadError, $script:changeWriteError) | Where-Object { $_ }) -join '   |   '
}

function Show-ChangeBatch {
    $changesGrid.Rows.Clear()
    $changesDetails.Clear()
    $index = $changesPicker.SelectedIndex
    if ($index -ge 0 -and $index -lt $script:changeHistory.Count) {
        foreach ($row in $script:changeHistory[$index].Changes) {
            $entry = if ($row.New) { $row.New } else { $row.Old }
            $name = if ($entry.DisplayName) { $entry.DisplayName } else { $entry.Name }
            $rowIndex = $changesGrid.Rows.Add([object[]]@($row.Change, $name, $entry.Scope))
            $changesGrid.Rows[$rowIndex].Tag = $row
        }
        $changesGrid.ClearSelection()
        if ($changesGrid.Rows.Count) { $changesGrid.Rows[0].Selected = $true }
    }
    Update-ChangeStatus
}
function Clear-UnreadChanges {
    $script:unreadChanges = 0
    $changesPage.Text = 'Zmiany'
}
$changesPicker.Add_SelectedIndexChanged({
    Show-ChangeBatch
    if ($tabs.SelectedTab -eq $changesPage -and $changesPicker.SelectedIndex -eq 0) { Clear-UnreadChanges }
})
$changesGrid.Add_SelectionChanged({
    $row = if ($changesGrid.SelectedRows.Count) { $changesGrid.SelectedRows[0].Tag }
    $parts = @(
        if ($row.Old) { "Przed`r`n$(Format-Entry $row.Old)" }
        if ($row.New) { "Po`r`n$(Format-Entry $row.New)" }
    )
    $changesDetails.Text = $parts -join "`r`n`r`n"
})

function Load-ChangeHistory {
    if (![IO.File]::Exists($script:changeHistoryPath)) { return }
    $found = @{}
    $invalid = 0
    try {
        foreach ($line in [IO.File]::ReadLines($script:changeHistoryPath, [Text.Encoding]::UTF8)) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            try {
                $batch = ConvertFrom-Json -InputObject $line
                $null = [datetimeoffset]$batch.At
                if (!$batch.Id -or !$batch.At -or !$batch.Changes.Count) { throw 'Nieprawidłowy zapis zmiany.' }
                $found[$batch.Id] = $batch
            }
            catch { $invalid++ }
        }
    }
    catch { $script:changeReadError = "Nie udało się odczytać całego dziennika. $($_.Exception.Message)" }
    if ($invalid -and !$script:changeReadError) {
        $script:changeReadError = "Pominięte uszkodzone zapisy: $invalid."
    }
    $script:changeHistory.Clear()
    $changesPicker.Items.Clear()
    foreach ($batch in ($found.Values | Sort-Object -Property @{Expression = { [datetimeoffset]$_.At }; Descending = $true})) {
        $script:changeHistory.Add($batch)
        $null = $changesPicker.Items.Add((Format-ChangeBatchLabel $batch))
    }
    if ($changesPicker.Items.Count) { $changesPicker.SelectedIndex = 0 } else { Update-ChangeStatus }
}

function Save-PendingChanges([switch]$Flush) {
    if (!$script:unwrittenChanges.Count -or (!$Flush -and (Get-Date) -lt $script:changeRetryAt)) { return }
    try {
        $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($script:changeHistoryPath))
        while ($script:unwrittenChanges.Count) {
            $json = $script:unwrittenChanges[0] | ConvertTo-Json -Depth 9 -Compress
            [IO.File]::AppendAllText($script:changeHistoryPath, "`n$json", [Text.UTF8Encoding]::new($false))
            $script:unwrittenChanges.RemoveAt(0)
        }
        if ($script:changeWriteError) {
            $script:changeWriteError = ''
            Update-ChangeStatus
        }
    }
    catch {
        $script:changeWriteError = 'Zapis dziennika wstrzymany. Program ponowi próbę.'
        $script:changeRetryAt = (Get-Date).AddSeconds(5)
        Update-ChangeStatus
    }
}

function Add-DetectedChanges([string]$Extension, $Rows) {
    $batch = [pscustomobject]@{
        Id = [guid]::NewGuid().ToString()
        At = [datetimeoffset]::Now.ToString('o')
        Extension = $Extension
        Changes = @($Rows)
    }
    $selected = $changesPicker.SelectedIndex
    $script:changeHistory.Insert(0, $batch)
    $script:unwrittenChanges.Add($batch)
    Save-PendingChanges
    $changesPicker.Items.Insert(0, (Format-ChangeBatchLabel $batch))
    $changesPicker.SelectedIndex = if ($selected -gt 0) { $selected + 1 } else { 0 }
    Show-ChangeBatch
    if ($tabs.SelectedTab -ne $changesPage -or $changesPicker.SelectedIndex -gt 0) {
        $script:unreadChanges += $Rows.Count
        $changesPage.Text = "Zmiany ($script:unreadChanges)"
    }
}

function Show-LiveView([switch]$KeepRows) {
    $script:view = 'Live'
    if (!$script:live) { return }
    $script:scanWarnings = @($script:live.Warnings)
    $scope = if ($script:live.Extension) { $script:live.Extension } else { 'wpisy ogólne' }
    $checkTime = ([datetime]::Parse($script:live.Generated)).ToString('HH:mm:ss')
    $mode = if ($watchBox.Checked) { 'monitorowanie co 25 s' } else { 'monitorowanie wstrzymane' }
    $stateLine.Text = "$scope   |   $mode   |   Odczyt: $checkTime   |   Uwagi: $($script:scanWarnings.Count)"
    if ($KeepRows) { return }
    Show-Rows @($script:live.Entries | ForEach-Object { [pscustomobject]@{ Change = ''; New = $_ } })
    $footer.Text = 'Aktualne rejestracje menu. Możesz zaznaczyć wpis, aby zobaczyć jego źródło.'
}

function Update-Catalog($Snapshot) {
    $category = [string]$catalogCategories.SelectedItem
    $isFileType = $category -eq 'Typy plików'
    $catalogTypes.Visible = $isFileType
    if (!$Snapshot) { return }

    $typeList = $Snapshot.FileTypes -join "`n"
    if ($typeList -cne $script:catalogTypeList) {
        $selectedType = $catalogTypes.SelectedItem
        $script:catalogPopulating = $true
        try {
            $catalogTypes.Items.Clear()
            $catalogTypes.Items.AddRange([object[]]$Snapshot.FileTypes)
            if ($selectedType -in $Snapshot.FileTypes) { $catalogTypes.SelectedItem = $selectedType }
            $script:catalogTypeList = $typeList
        }
        finally { $script:catalogPopulating = $false }
    }

    $scopes = if ($isFileType) { $Snapshot.FileTypeScopes } else { $menuScopes[$category] }
    $entries = @()
    if ($isFileType -and !$catalogTypes.SelectedItem) {
        $catalogStatus.Text = 'Wybierz rozszerzenie z listy, aby zobaczyć jego wpisy.'
    } elseif ($isFileType -and $Snapshot.Extension -ne $catalogTypes.SelectedItem) {
        $catalogStatus.Text = "Odczytuję wpisy dla $($catalogTypes.SelectedItem)…"
    } else {
        $entries = @($Snapshot.Entries | Where-Object { $_.Scope -in $scopes } | Sort-Object DisplayName, Name)
        $caption = if ($isFileType) { [string]$catalogTypes.SelectedItem } else { $category }
        $catalogStatus.Text = "$caption   |   Wpisy: $($entries.Count)"
    }

    $signature = $entries | Select-Object Id, DisplayName, Name, Kind, State, ShiftOnly, Source, Target | ConvertTo-Json -Compress
    if ($signature -ceq $script:catalogSignature) { return }
    $script:catalogSignature = $signature
    $selectedId = if ($catalogGrid.SelectedRows.Count) { $catalogGrid.SelectedRows[0].Tag.Id }
    $first = $catalogGrid.FirstDisplayedScrollingRowIndex
    $catalogGrid.Rows.Clear()
    $selectedRow = $null
    foreach ($entry in $entries) {
        $name = if ($entry.DisplayName) { $entry.DisplayName } else { $entry.Name }
        $state = if ($entry.ShiftOnly -and $entry.State -eq 'Zarejestrowano') { 'Po przytrzymaniu Shift' } else { $entry.State }
        $index = $catalogGrid.Rows.Add([object[]]@($name, $state, $entry.Kind))
        $row = $catalogGrid.Rows[$index]
        $row.Tag = $entry
        if ($entry.Id -eq $selectedId) { $selectedRow = $row }
    }
    $catalogGrid.ClearSelection()
    $catalogDetails.Clear()
    if ($first -ge 0 -and $first -lt $catalogGrid.Rows.Count) { $catalogGrid.FirstDisplayedScrollingRowIndex = $first }
    if ($selectedRow) { $selectedRow.Selected = $true }
}

function Accept-LiveSnapshot($Snapshot) {
    $prior = $script:live
    $script:live = $Snapshot
    Set-ComparisonBase $Snapshot 'Pierwszy odczyt w tej sesji' -KeepExisting
    $sameScope = $prior -and $prior.Extension -eq $Snapshot.Extension
    $changes = if ($sameScope) { @(Compare-Snapshot $prior $Snapshot) } else { @() }
    $confirmed = @($changes | Where-Object { $_ -and $_.Change -ne 'MSIX – do weryfikacji' })
    if ($confirmed.Count) {
        Add-DetectedChanges $Snapshot.Extension $confirmed
        $preview = @($confirmed | Select-Object -First 3 | ForEach-Object {
            $entry = if ($_.New) { $_.New } else { $_.Old }
            "$($_.Change) $($entry.Name)"
        }) -join [Environment]::NewLine
        if ($watchBox.Checked) {
            $tray.ShowBalloonTip(5000, "Menu kontekstowe – zmiany: $($confirmed.Count)", $preview, 'Info')
        }
    }
    Update-Catalog $Snapshot
    if ($script:view -eq 'Live') {
        $keepRows = $sameScope -and !$changes.Count
        Show-LiveView -KeepRows:$keepRows
    }
}

$sourcePath = $PSCommandPath
$script:menuWorker = $null
$script:menuPending = $null
$script:menuEvents = [Collections.Concurrent.ConcurrentDictionary[string,object]]::new()
$script:shownMenu = $null
$script:observationQueue = [Collections.Concurrent.ConcurrentQueue[object]]::new()
$script:unwrittenObservations = [Collections.Generic.List[object]]::new()
$script:observedCatalog = $null
$script:observationError = ''
$script:retryObservationAt = [datetime]::MinValue
$script:observationPath = Join-Path $script:dataDirectory 'obserwacje.json'

function Show-ObservedCategory {
    $selected = [string]$observedCategory.SelectedItem
    $groups = @($script:observedCatalog.Groups | Where-Object {
        $selected -eq 'Wszystkie kategorie' -or $_.Name -eq $selected
    })
    $observedGrid.Rows.Clear()
    $observedGrid.Columns[2].Visible = !$observedLatest.Checked
    foreach ($column in $observedGrid.Columns) {
        $column.SortMode = if ($observedLatest.Checked) { 'NotSortable' } else { 'Automatic' }
    }

    if ($observedLatest.Checked) {
        $lastGroup = $groups | Where-Object LastMenu |
            Sort-Object -Property @{Expression = { [datetimeoffset]$_.LastMenu.At }; Descending = $true} |
            Select-Object -First 1
        if ($lastGroup) {
            $time = ([datetimeoffset]$lastGroup.LastMenu.At).ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss')
            foreach ($name in $lastGroup.LastMenu.Items) {
                $null = $observedGrid.Rows.Add([object[]]@($name, $time, $null))
            }
            $context = if ($lastGroup.LastMenu.TargetName) {
                "$($lastGroup.Name) – $($lastGroup.LastMenu.TargetName)"
            } else { $lastGroup.Name }
            $status = "$context   |   Pozycje w ostatnim odczycie: $($lastGroup.LastMenu.Items.Count)"
        } else {
            $status = 'Otwórz menu PPM, aby zapisać jego pełną listę w tej wersji programu.'
        }
    } else {
        $actions = @($groups.Actions | Group-Object -Property Name -CaseSensitive | Sort-Object Name)
        foreach ($action in $actions) {
            $latest = $action.Group | Sort-Object -Property @{Expression = { [datetimeoffset]$_.LastSeen }; Descending = $true} |
                Select-Object -First 1
            $time = ([datetimeoffset]$latest.LastSeen).ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss')
            $max = ($action.Group | Measure-Object -Property MaxOccurrences -Maximum).Maximum
            $null = $observedGrid.Rows.Add([object[]]@($action.Name, $time, $max))
        }
        $status = if ($actions.Count) { "$selected   |   Różne nazwy akcji: $($actions.Count)" } else {
            'Kliknij prawym przyciskiem plik albo folder w Eksploratorze, aby dodać pierwsze akcje.'
        }
    }
    $observedGrid.ClearSelection()
    $observedStatus.Text = if ($script:observationError) { $script:observationError } else { $status }
}

function Show-ObservedCatalog($Catalog) {
    $script:observedCatalog = $Catalog
    $names = @('Wszystkie kategorie') + @($Catalog.Groups | ForEach-Object Name)
    if (($observedCategory.Items -join "`n") -cne ($names -join "`n")) {
        $selected = $observedCategory.SelectedItem
        $observedCategory.BeginUpdate()
        try {
            $observedCategory.Items.Clear()
            $observedCategory.Items.AddRange([object[]]$names)
            if ($selected -in $names) { $observedCategory.SelectedItem = $selected }
            elseif ($names.Count) { $observedCategory.SelectedIndex = 0 }
        }
        finally { $observedCategory.EndUpdate() }
    }
    Show-ObservedCategory
}
$observedCategory.Add_SelectedIndexChanged({ Show-ObservedCategory })
$observedLatest.Add_CheckedChanged({ Show-ObservedCategory })

function Update-ObservedCatalog([switch]$Flush) {
    $record = $null
    while ($script:observationQueue.TryDequeue([ref]$record)) { $script:unwrittenObservations.Add($record) }
    if (!$script:unwrittenObservations.Count -or (!$Flush -and (Get-Date) -lt $script:retryObservationAt)) { return }
    try {
        $lockTimeout = if ($Flush) { 1500 } else { 0 }
        $catalog = Save-MenuObservations $script:observationPath $script:unwrittenObservations $lockTimeout
        if ($catalog) {
            $script:unwrittenObservations.Clear()
            $script:observationError = ''
            Show-ObservedCatalog $catalog
        }
    }
    catch {
        $script:retryObservationAt = (Get-Date).AddSeconds(5)
        $script:observationError = "Nie udało się zapisać katalogu. $($_.Exception.Message)"
        $observedStatus.Text = $script:observationError
    }
}

function Start-MenuMonitor {
    try {
        $script:menuWorker = [powershell]::Create()
        $null = $script:menuWorker.AddCommand($sourcePath).AddParameter('Mode', 'ReadMenu').
            AddParameter('MenuEvents', $script:menuEvents).AddParameter('Observations', $script:observationQueue)
        $script:menuPending = $script:menuWorker.BeginInvoke()
    }
    catch {
        if ($script:menuWorker) { $script:menuWorker.Dispose() }
        $script:menuWorker = $null
        $menuStatus.Text = 'Nie udało się uruchomić monitorowania menu.'
    }
}

function Update-MenuCapture([switch]$Refresh) {
    if ($script:menuPending -and $script:menuPending.IsCompleted) {
        $script:menuWorker.Dispose()
        $script:menuWorker = $null
        $script:menuPending = $null
        $menuStatus.Text = 'Monitorowanie menu zakończyło się. Uruchom program ponownie, aby wznowić odczyt.'
        return
    }
    if (!$script:menuPending) { return }
    $choice = [string]$menuChoice.SelectedItem
    $capture = $null
    $null = $script:menuEvents.TryGetValue($choice, [ref]$capture)
    if (!$Refresh -and [object]::ReferenceEquals($capture, $script:shownMenu)) { return }
    $script:shownMenu = $capture
    $menuItems.Items.Clear()
    if ($menuPicture.Image) {
        $oldImage = $menuPicture.Image
        $menuPicture.Image = $null
        $oldImage.Dispose()
    }
    if ($capture.Image) {
        $stream = [IO.MemoryStream]::new([byte[]]$capture.Image)
        try {
            $decoded = [Drawing.Image]::FromStream($stream)
            try { $menuPicture.Image = [Drawing.Bitmap]::new($decoded) }
            finally { $decoded.Dispose() }
        }
        finally { $stream.Dispose() }
    }
    $menuPicture.Visible = $null -ne $menuPicture.Image
    $menuResult.ColumnStyles[1].Width = if (!$menuPicture.Image) { 0 } elseif ($capture.Items.Count) { 50 } else { 100 }
    $menuResult.ColumnStyles[0].Width = 100 - $menuResult.ColumnStyles[1].Width
    if (!$capture) {
        $menuStatus.Text = if ($choice -eq 'Ostatnie menu') {
            'Czekam na pierwsze menu w Eksploratorze…'
        } else {
            "Brak odczytanego menu dla kategorii '$choice'."
        }
        return
    }

    $menuItems.Items.AddRange([object[]]$capture.Items)
    $title = if ($capture.Name) { "$($capture.Kind) – $($capture.Name)" } else { $capture.Kind }
    $result = if ($capture.Items.Count -and $capture.Image) {
        "Obraz menu i odczytane nazwy ($($capture.Items.Count))"
    } elseif ($capture.Items.Count) {
        "Odczytane nazwy ($($capture.Items.Count))"
    } elseif ($capture.Image) {
        'Obraz menu. Windows nie udostępnił nazw pozycji.'
    } else {
        'Nie udało się odczytać otwartego menu.'
    }
    $menuStatus.Text = "$title   |   $result"
}
$menuChoice.Add_SelectedIndexChanged({ Update-MenuCapture -Refresh })

function Start-LiveScan([string]$Scope) {
    if ($script:pending) { return }
    $script:pendingScope = $Scope
    $script:worker = [powershell]::Create()
    try {
        $null = $script:worker.AddCommand($sourcePath).AddParameter('Mode','Scan').AddParameter('Extension',$Scope)
        $script:pending = $script:worker.BeginInvoke()
        $buttons['Odśwież teraz'].Enabled = $false
        if (!$script:live) { $stateLine.Text = 'Odczyt aktualnego stanu…' }
    }
    catch {
        $script:worker.Dispose()
        $script:worker = $null
        throw
    }
}

function Request-CatalogScan([string]$Scope) {
    if ($script:pending) {
        $script:catalogQueued = $Scope
        return
    }
    try { Start-LiveScan $Scope }
    catch { $catalogStatus.Text = 'Nie udało się uruchomić odczytu katalogu.' }
}

$catalogCategories.Add_SelectedIndexChanged({
    if ($catalogCategories.SelectedItem -eq 'Typy plików' -and $catalogTypes.SelectedItem -and
        $catalogTypes.SelectedItem -ne $script:live.Extension) {
        Request-CatalogScan ([string]$catalogTypes.SelectedItem)
    }
    Update-Catalog $script:live
})
$catalogTypes.Add_SelectedIndexChanged({
    if ($script:catalogPopulating -or !$catalogTypes.SelectedItem) { return }
    Request-CatalogScan ([string]$catalogTypes.SelectedItem)
    Update-Catalog $script:live
})
$catalogRefresh.Add_Click({
    $scope = if ($catalogCategories.SelectedItem -eq 'Typy plików') { $catalogTypes.SelectedItem } else { $script:pendingScope }
    if ($null -ne $scope) {
        $catalogStatus.Text = 'Odświeżam katalog…'
        Request-CatalogScan ([string]$scope)
    }
})

$timer = [Windows.Forms.Timer]::new()
$timer.Interval = 300
$timer.Add_Tick({
    Update-MenuCapture
    Update-ObservedCatalog
    Save-PendingChanges
    if ($script:pending) {
        if (!$script:pending.IsCompleted) { return }
        try {
            $output = $script:worker.EndInvoke($script:pending)
            if (!$output.Count) { throw 'Skan nie zwrócił wyniku.' }
            Accept-LiveSnapshot $output[0]
        }
        catch {
            $script:scanWarnings = @($_.Exception.Message)
            $stateLine.Text = 'Skan się nie powiódł. Szczegóły są w Uwagach skanowania.'
            $catalogStatus.Text = 'Nie udało się odczytać katalogu. Kliknij Odśwież katalog, aby ponowić próbę.'
        }
        finally {
            $script:worker.Dispose()
            $script:worker = $null
            $script:pending = $null
            $script:nextScan = (Get-Date).AddSeconds(25)
            $buttons['Odśwież teraz'].Enabled = $true
        }
        if ($null -ne $script:catalogQueued) {
            $queuedScope = $script:catalogQueued
            $script:catalogQueued = $null
            if ($queuedScope -ne $script:live.Extension) { Request-CatalogScan $queuedScope }
        }
        return
    }
    if ($watchBox.Checked -and (Get-Date) -ge $script:nextScan) {
        try { Start-LiveScan $script:pendingScope }
        catch {
            $stateLine.Text = 'Nie udało się uruchomić skanowania.'
            $script:scanWarnings = @($_.Exception.Message)
            $script:nextScan = (Get-Date).AddSeconds(25)
        }
    }
})
$buttons['Odśwież teraz'].Add_Click({
    Run-Action {
        $scope = Convert-Extension $extensionBox.Text
        $script:view = 'Live'
        Start-LiveScan $scope
    }
})
$extensionBox.Add_KeyDown({
    if ($_.KeyCode -eq 'Enter' -and $buttons['Odśwież teraz'].Enabled) {
        $_.SuppressKeyPress = $true
        $buttons['Odśwież teraz'].PerformClick()
    }
})
$buttons['Aktualny stan'].Add_Click({ Show-LiveView })
$buttons['Ostatnie zmiany'].Add_Click({ Open-ChangeHistory })
$watchBox.Add_CheckedChanged({
    if ($script:view -eq 'Live') { Show-LiveView -KeepRows }
    if ($watchBox.Checked) { $script:nextScan = Get-Date }
})
$buttons['Zapisz stan'].Add_Click({
    Run-Action {
        $suffix = Convert-Extension $extensionBox.Text
        $path = Select-Json 'Gdzie zapisać stan menu?' -Save
        if (!$path) { return }
        $snapshot = Read-Registrations $suffix
        $snapshot | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $path -Encoding UTF8
        $label = [IO.Path]::GetFileName($path)
        Set-ComparisonBase $snapshot $label -KeepExisting
        Show-Snapshot $snapshot $label
    }
})
$buttons['Wybierz zapis bazowy'].Add_Click({
    Run-Action {
        $path = Select-Json 'Wybierz wcześniejszy zapis jako bazę porównania'
        if (!$path) { return }
        $snapshot = Read-Snapshot $path
        $label = [IO.Path]::GetFileName($path)
        Set-ComparisonBase $snapshot $label
        Show-Snapshot $snapshot $label
    }
})
$buttons['Porównaj z teraz'].Add_Click({
    Run-Action {
        $scope = [string](Convert-Extension $extensionBox.Text)
        $base = $script:comparisonBases[$scope]
        if (!$base) { throw 'Najpierw odczytaj aktualny stan albo wybierz wcześniejszy zapis bazowy dla tego zakresu.' }
        Show-Comparison $base.Snapshot (Read-Registrations $scope) $base.Label 'Aktualny odczyt'
    }
})
$buttons['Porównaj dwa pliki'].Add_Click({
    Run-Action {
        $oldPath = Select-Json 'Wybierz wcześniejszy zapis'
        if (!$oldPath) { return }
        $newPath = Select-Json 'Wybierz późniejszy zapis'
        if ($newPath) {
            Show-Comparison (Read-Snapshot $oldPath) (Read-Snapshot $newPath) ([IO.Path]::GetFileName($oldPath)) ([IO.Path]::GetFileName($newPath))
        }
    }
})
$buttons['Uwagi skanowania'].Add_Click({
    $message = if ($script:scanWarnings.Count) { ($script:scanWarnings | Select-Object -Unique) -join [Environment]::NewLine } else { 'Brak uwag.' }
    [Windows.Forms.MessageBox]::Show($form, $message, 'Uwagi skanowania') | Out-Null
})
$form.Add_Shown({
    Load-ChangeHistory
    try { Show-ObservedCatalog (Read-ObservedCatalog $script:observationPath) }
    catch {
        $script:observationError = "Nie udało się wczytać katalogu. $($_.Exception.Message)"
        $observedStatus.Text = $script:observationError
    }
    Start-MenuMonitor
    Run-Action { Start-LiveScan '' }
    $timer.Start()
})
$tabs.Add_SelectedIndexChanged({
    if ($tabs.SelectedTab -eq $changesPage -and $changesPicker.SelectedIndex -eq 0) { Clear-UnreadChanges }
    if ($tabs.SelectedTab -eq $registryPage -and !$script:splitInitialized) {
        $split.SplitterDistance = [int]($split.Height * 0.70)
        $script:splitInitialized = $true
    }
})
$form.Add_FormClosed({
    $timer.Stop()
    $timer.Dispose()
    if ($script:worker) {
        $script:worker.Stop()
        $script:worker.Dispose()
    }
    if ($script:menuWorker) {
        $script:menuWorker.Stop()
        $script:menuWorker.Dispose()
    }
    Update-ObservedCatalog -Flush
    Save-PendingChanges -Flush
    if ($menuPicture.Image) { $menuPicture.Image.Dispose() }
    $tray.Visible = $false
    $tray.Dispose()
})
[void]$form.ShowDialog()
$form.Dispose()

