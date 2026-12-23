@echo off
set NAME=seed
if exist %NAME%.txt (
  echo found %NAME%.txt
) else (
  echo missing %NAME%.txt
)
pause
