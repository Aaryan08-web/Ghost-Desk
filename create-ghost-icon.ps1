Add-Type -AssemblyName System.Drawing

$path = Join-Path $PSScriptRoot "apps\desktop\src-tauri\icons\icon.ico"
New-Item -ItemType Directory -Force (Split-Path $path) | Out-Null

$bmp = New-Object System.Drawing.Bitmap 256, 256
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.Clear([System.Drawing.Color]::FromArgb(7, 11, 20))

$font = New-Object System.Drawing.Font("Arial", 150, [System.Drawing.FontStyle]::Bold)
$brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(59, 130, 246))

$g.DrawString("G", $font, $brush, 43, 28)

$handle = $bmp.GetHicon()
$icon = [System.Drawing.Icon]::FromHandle($handle)

$stream = [System.IO.File]::Create($path)
$icon.Save($stream)
$stream.Close()

Add-Type @"
using System;
using System.Runtime.InteropServices;
public class IconCleanup {
    [DllImport("user32.dll")]
    public static extern bool DestroyIcon(IntPtr handle);
}
"@

[IconCleanup]::DestroyIcon($handle) | Out-Null

$icon.Dispose()
$g.Dispose()
$bmp.Dispose()
$font.Dispose()
$brush.Dispose()

Write-Host "Valid GHOST icon generated at $path" -ForegroundColor Green