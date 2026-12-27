Option Explicit
Dim fso, name
Set fso = CreateObject("Scripting.FileSystemObject")
name = "seed.txt"
If fso.FileExists(name) Then
  WScript.Echo "found " & name
Else
  WScript.Echo "missing " & name
End If
