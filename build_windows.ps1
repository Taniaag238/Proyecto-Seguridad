$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
python -m pip install -r requirements.txt pyinstaller
if ($LASTEXITCODE -ne 0) { throw 'Error instalando dependencias' }
python -m PyInstaller --noconfirm --clean --windowed --onedir --name ARCANA --add-data 'assets;assets' src/main.py
if ($LASTEXITCODE -ne 0) { throw 'Error compilando ARCANA' }
Write-Host 'Ejecutable: dist\ARCANA\ARCANA.exe (distribuir toda la carpeta ARCANA)'
