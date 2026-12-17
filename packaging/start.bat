@echo off
rem Quring testnet one-click start (Windows x64)
rem Usage: start.bat [--mine] [--devices 0,1] [--no-browser]
rem Testnet coins have no value; design unproven; 0%% premine.
setlocal EnableDelayedExpansion
cd /d "%~dp0"
set MINE=0& set DEVICES=0& set BROWSER=1
:parse
if "%~1"=="" goto done
if "%~1"=="--mine" set MINE=1
if "%~1"=="--devices" set DEVICES=%~2& shift
if "%~1"=="--no-browser" set BROWSER=0
shift& goto parse
:done
set QAM_OPENSSL35=%CD%\openssl
set OQS_INSTALL_PATH=%CD%
set PYTHONPATH=%CD%\app;%CD%\app\site-packages
set PYTHONNOUSERSITE=1
set PATH=%CD%\openssl\lib64;%CD%\lib;%PATH%
set PY=%CD%\python\python.exe
set SEED=35.208.250.239:31415@node_id=29df30f40a28802fcc51dc9a1216c64e1308ed78d59e426a729a046883452237
if not exist data mkdir data
if not exist logs mkdir logs

"%PY%" -c "import json,urllib.request;r=urllib.request.Request('http://127.0.0.1:31416/',data=json.dumps({'method':'getinfo','params':{}}).encode(),headers={'Content-Type':'application/json'});print(json.loads(urllib.request.urlopen(r,timeout=5).read())['result'])" >nul 2>&1
if %errorlevel%==0 (
  echo Node already running.
) else (
  echo Starting node, connecting seed %SEED% ...
  start /b "" "%PY%" -m qam_node --datadir "%CD%\data" --network testnet --seed "%SEED%" --mine-gpu > logs\node.log 2>&1
  for /l %%i in (1,1,60) do (
    "%PY%" -c "import json,urllib.request;r=urllib.request.Request('http://127.0.0.1:31416/',data=json.dumps({'method':'getinfo','params':{}}).encode(),headers={'Content-Type':'application/json'});urllib.request.urlopen(r,timeout=5)" >nul 2>&1 && goto up
    timeout /t 1 /nobreak >nul
  )
  echo Node failed to start, see logs\node.log & type logs\node.log & exit /b 1
)
:up
echo Dashboard: %CD%\dashboard.html
if %BROWSER%==1 start "" "%CD%\dashboard.html"
if %MINE%==1 (
  where nvidia-smi >nul 2>&1 || (echo No NVIDIA driver found; node keeps running, GPU mining unavailable. & exit /b 0)
  if not exist data\dag-epoch0.bin (
    echo First mining run: generating epoch0 DAG locally ^(~1GB, once^)...
    bin\dag-gen.exe data\dag-epoch0.bin %NUMBER_OF_PROCESSORS%
  )
  echo Starting GPU miner devices=%DEVICES% ^(Ctrl-C stops miner, node keeps running^)
  "%PY%" bin\qam-gpu-miner.py --rpc http://127.0.0.1:31416 --bin "%CD%\bin\ethash_cuda_mine.exe" --dag "%CD%\data\dag-epoch0.bin" --devices %DEVICES%
) else (
  echo Node syncing. Mine with: start.bat --mine --devices 0
)
endlocal
