# Draws the notification-area icons from build/icon.png: the brand gem with a padlock badge.
# Locked has a closed padlock on a light badge and a dimmed gem; unlocked has an open padlock on the
# accent color. The two differ in shape as well as color, and each badge has a ring of the opposite
# brightness, so it stands out on a light or a dark taskbar. Every size is drawn at that size rather
# than scaled, because Windows picks the frame that matches the display scale (16px at 100%).
# Usage: powershell -File scripts/build-tray-icons.ps1 [preview-directory]
param([string]$PreviewDirectory)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$projectRoot = Split-Path -Parent $PSScriptRoot
$source = [System.Drawing.Bitmap]::FromFile((Join-Path $projectRoot 'build/icon.png'))
# 16-48 cover 100%-300% display scale; 64 is for the larger icons some shells request.
$sizes = @(16, 20, 24, 28, 32, 40, 48, 64)
$accent = [System.Drawing.Color]::FromArgb(255, 107, 179, 173)
$ink = [System.Drawing.Color]::FromArgb(255, 18, 20, 22)
$paper = [System.Drawing.Color]::FromArgb(255, 236, 239, 241)

function New-Frame([int]$size, [bool]$unlocked) {
  $bitmap = [System.Drawing.Bitmap]::new($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
  try {
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    # The gem fills the top-left; the badge covers its lower-right corner.
    $gem = $size
    $attributes = [System.Drawing.Imaging.ImageAttributes]::new()
    if (-not $unlocked) {
      # Locked: the gem loses its color but not its light, so it stays visible on a dark taskbar.
      $gray = [single[][]]@(
        [single[]]@(0.3, 0.3, 0.3, 0, 0), [single[]]@(0.59, 0.59, 0.59, 0, 0), [single[]]@(0.11, 0.11, 0.11, 0, 0),
        [single[]]@(0, 0, 0, 1, 0), [single[]]@(0.12, 0.12, 0.12, 0, 1))
      $attributes.SetColorMatrix([System.Drawing.Imaging.ColorMatrix]::new($gray))
    }
    $graphics.DrawImage($source, [System.Drawing.Rectangle]::new(0, 0, $gem, $gem), 0, 0, $source.Width, $source.Height, [System.Drawing.GraphicsUnit]::Pixel, $attributes)
    $attributes.Dispose()

    $badge = [Math]::Max(9, [Math]::Round($size * 0.56))
    $ring = [Math]::Max(1, [Math]::Round($size / 16))
    $x = $size - $badge; $y = $size - $badge
    $fill = if ($unlocked) { $accent } else { $paper }
    $glyph = $ink
    $graphics.FillEllipse([System.Drawing.SolidBrush]::new($ink), $x - $ring, $y - $ring, $badge + $ring, $badge + $ring)
    $graphics.FillEllipse([System.Drawing.SolidBrush]::new($fill), $x, $y, $badge - $ring, $badge - $ring)

    # The padlock, centered in the badge: a body and a shackle. Open, the shackle keeps its left leg
    # and stops short on the right, as the common "unlocked" symbol does.
    $inner = $badge - $ring
    $cx = $x + $inner / 2.0; $cy = $y + $inner / 2.0
    $bodyWidth = $inner * 0.56; $bodyHeight = $inner * 0.38
    $bodyTop = $cy - $bodyHeight * 0.15
    $stroke = [Math]::Max(1.0, $inner * 0.12)
    $graphics.FillRectangle([System.Drawing.SolidBrush]::new($glyph), [single]($cx - $bodyWidth / 2), [single]$bodyTop, [single]$bodyWidth, [single]$bodyHeight)
    $pen = [System.Drawing.Pen]::new($glyph, [single]$stroke)
    $shackleWidth = $bodyWidth * 0.66
    $left = $cx - $shackleWidth / 2
    $top = $bodyTop - $inner * 0.3 + $stroke / 2
    $legTop = $top + $shackleWidth / 2
    $sweep = if ($unlocked) { 120 } else { 180 }
    $graphics.DrawArc($pen, [single]$left, [single]$top, [single]$shackleWidth, [single]$shackleWidth, 180, $sweep)
    $graphics.DrawLine($pen, [single]$left, [single]$legTop, [single]$left, [single]($bodyTop + 0.5))
    if (-not $unlocked) { $graphics.DrawLine($pen, [single]($left + $shackleWidth), [single]$legTop, [single]($left + $shackleWidth), [single]($bodyTop + 0.5)) }
    $pen.Dispose()
  } finally { $graphics.Dispose() }
  return $bitmap
}

function Write-Icon([string]$name, [bool]$unlocked) {
  $frames = @()
  foreach ($size in $sizes) {
    $bitmap = New-Frame $size $unlocked
    $stream = [System.IO.MemoryStream]::new()
    try {
      $bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
      $frames += ,$stream.ToArray()
      if ($PreviewDirectory) { $bitmap.Save((Join-Path $PreviewDirectory "$name-$size.png"), [System.Drawing.Imaging.ImageFormat]::Png) }
    } finally { $stream.Dispose(); $bitmap.Dispose() }
  }
  $output = [System.IO.File]::Create((Join-Path $projectRoot "build/$name.ico"))
  $writer = [System.IO.BinaryWriter]::new($output)
  try {
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
      $writer.Write([byte]$sizes[$i]); $writer.Write([byte]$sizes[$i])
      $writer.Write([byte]0); $writer.Write([byte]0)
      $writer.Write([uint16]1); $writer.Write([uint16]32)
      $writer.Write([uint32]$frames[$i].Length); $writer.Write([uint32]$offset)
      $offset += $frames[$i].Length
    }
    foreach ($frame in $frames) { $writer.Write([byte[]]$frame) }
  } finally { $writer.Dispose(); $output.Dispose() }
}

try {
  if ($PreviewDirectory) { New-Item -ItemType Directory -Path $PreviewDirectory -Force | Out-Null }
  Write-Icon 'tray-locked' $false
  Write-Icon 'tray-unlocked' $true
} finally { $source.Dispose() }
