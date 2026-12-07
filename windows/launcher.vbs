' PERC H730P Manager - lancador sem janela de console
' 1) garante que o backend (tarefa agendada "PERCManager Server", roda como SYSTEM) esta no ar
' 2) abre a interface como App Desktop no Microsoft Edge
Option Explicit
Dim sh, http, ok, i, url, edge, fso
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
url = "http://127.0.0.1:8730/"

Function Alive()
  On Error Resume Next
  Dim h : Set h = CreateObject("MSXML2.ServerXMLHTTP.6.0")
  h.setTimeouts 1000, 1000, 2000, 2000
  h.open "GET", url & "api/health", False
  h.send
  Alive = (Err.Number = 0 And h.status = 200)
  On Error GoTo 0
End Function

ok = Alive()
If Not ok Then
  sh.Run "schtasks.exe /Run /TN ""PERCManager Server""", 0, True
  For i = 1 To 20
    WScript.Sleep 500
    If Alive() Then ok = True : Exit For
  Next
End If

edge = sh.ExpandEnvironmentStrings("%ProgramFiles(x86)%") & "\Microsoft\Edge\Application\msedge.exe"
If Not fso.FileExists(edge) Then edge = sh.ExpandEnvironmentStrings("%ProgramFiles%") & "\Microsoft\Edge\Application\msedge.exe"
If fso.FileExists(edge) Then
  sh.Run """" & edge & """ --app=" & url & " --window-size=1360,860 --user-data-dir=""" & sh.ExpandEnvironmentStrings("%LOCALAPPDATA%") & "\PERCManager\edge""", 1, False
Else
  sh.Run url, 1, False
End If
If Not ok Then MsgBox "O servidor local do PERC Manager nao respondeu em 10s." & vbCrLf & "Veja C:\PERCManager\logs\server.log", 48, "PERC H730P Manager"
