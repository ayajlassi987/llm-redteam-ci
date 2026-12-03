@echo off
rem Command Prompt (cmd.exe) wrapper: runs tasks.ps1 through PowerShell with the same arguments.
rem   tasks help
rem   tasks eval-mock
rem   tasks eval -Candidate configs/candidate.yaml -Target http://localhost:8000
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tasks.ps1" %*
exit /b %ERRORLEVEL%
