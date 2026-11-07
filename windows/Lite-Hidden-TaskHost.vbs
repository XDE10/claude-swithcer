Option Explicit
Dim shell, fso, root, client, native, repair, ps, command, rc
If WScript.Arguments.Count <> 1 Then WScript.Quit 2
client = WScript.Arguments(0)
If client <> "Claude" And client <> "Kiro" Then WScript.Quit 2
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
Set shell = CreateObject("WScript.Shell")
repair = fso.BuildPath(root, "windows\Auto-Reconcile.ps1")
native = fso.BuildPath(root, "bin\AISLiteNative.exe")
ps = fso.BuildPath(shell.ExpandEnvironmentStrings("%SystemRoot%"), "System32\WindowsPowerShell\v1.0\powershell.exe")
' The one-shot preflight must finish successfully before the native executable
' is allowed to launch. A failure never falls back to direct application launch.
command = Chr(34) & ps & Chr(34) & " -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " & _
          Chr(34) & repair & Chr(34) & " -Client " & client
rc = shell.Run(command, 0, True)
If rc <> 0 Then WScript.Quit rc
' Native process is asynchronous: do not keep a resident WScript/PowerShell host.
command = Chr(34) & native & Chr(34) & " " & client
rc = shell.Run(command, 0, False)
WScript.Quit rc
