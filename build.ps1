# Builds the portable app folder dist\FreeGuard (FreeGuard.exe + README + LICENSE).
# Needs only Windows: it uses the C# compiler that ships with the .NET Framework in Windows.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$out = "$PSScriptRoot\dist\FreeGuard"
New-Item -ItemType Directory -Force build, $out | Out-Null

# App icon: blue shield with a check mark, as a PNG-compressed .ico
Add-Type -AssemblyName System.Drawing
$pngs = foreach ($size in 256, 48, 32, 16) {
    $bmp = New-Object Drawing.Bitmap $size, $size
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.ScaleTransform($size / 256, $size / 256)
    $shield = New-Object Drawing.Drawing2D.GraphicsPath
    $shield.AddLine(128, 16, 222, 52); $shield.AddLine(222, 52, 222, 118)
    $shield.AddBezier(222, 118, 222, 180, 182, 222, 128, 242)
    $shield.AddBezier(128, 242, 74, 222, 34, 180, 34, 118)
    $shield.CloseFigure()
    $brush = New-Object Drawing.Drawing2D.LinearGradientBrush (New-Object Drawing.Point 0, 16), (New-Object Drawing.Point 0, 242),
        ([Drawing.Color]::FromArgb(110, 163, 255)), ([Drawing.Color]::FromArgb(52, 108, 238))
    $g.FillPath($brush, $shield)
    $pen = New-Object Drawing.Pen ([Drawing.Color]::White), 22
    $pen.StartCap = $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
    $g.DrawLines($pen, [Drawing.Point[]]@((New-Object Drawing.Point 84, 128), (New-Object Drawing.Point 116, 160), (New-Object Drawing.Point 174, 98)))
    $g.Dispose()
    $ms = New-Object IO.MemoryStream
    $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    , @($size, $ms.ToArray())
}
$ico = New-Object IO.BinaryWriter ([IO.File]::Create("$PSScriptRoot\build\FreeGuard.ico"))
$ico.Write([uint16]0); $ico.Write([uint16]1); $ico.Write([uint16]$pngs.Count)
$offset = 6 + 16 * $pngs.Count
foreach ($p in $pngs) {
    $ico.Write([byte]($p[0] % 256)); $ico.Write([byte]($p[0] % 256))   # 256 is stored as 0
    $ico.Write([uint16]0); $ico.Write([uint16]1); $ico.Write([uint16]32)
    $ico.Write([uint32]$p[1].Length); $ico.Write([uint32]$offset); $offset += $p[1].Length
}
foreach ($p in $pngs) { $ico.Write([byte[]]$p[1]) }
$ico.Close()

# Compile
$fw = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"; $wpf = "$fw\WPF"
$sma = (Get-ChildItem "$env:WINDIR\Microsoft.NET\assembly\GAC_MSIL\System.Management.Automation" -Recurse -Filter System.Management.Automation.dll)[0].FullName
Push-Location src
& "$fw\csc.exe" /nologo /nowarn:4014 /target:winexe /optimize+ /out:"$out\FreeGuard.exe" /win32icon:..\build\FreeGuard.ico /win32manifest:app.manifest `
    /r:"$wpf\PresentationFramework.dll" /r:"$wpf\PresentationCore.dll" /r:"$wpf\WindowsBase.dll" /r:"$fw\System.Xaml.dll" `
    /r:System.Windows.Forms.dll /r:System.Security.dll /r:Microsoft.VisualBasic.dll /r:System.Core.dll /r:System.Xml.Linq.dll /r:System.Drawing.dll /r:System.Management.dll /r:"$sma" `
    /resource:MainWindow.xaml,MainWindow.xaml /resource:Exceptions.xaml,Exceptions.xaml /resource:Alert.xaml,Alert.xaml /resource:Styles.xaml,Styles.xaml FreeGuard.cs
$code = $LASTEXITCODE
Pop-Location
if ($code) { throw 'Compile failed' }
Copy-Item README.md, LICENSE $out

# Self-test (loads the exe as a library, so no admin prompt)
powershell -NoProfile -Command "[void][Reflection.Assembly]::LoadFrom('$out\FreeGuard.exe'); if (-not [Core]::SelfTest()) { exit 1 }"
if ($LASTEXITCODE) { throw 'Self-test failed' }
"Self-test passed. Done: $out"
