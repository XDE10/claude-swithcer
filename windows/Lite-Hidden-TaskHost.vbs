Option Explicit
Dim shell, fso, root, client, repair, ps, command, rc, systemFolder, env
If WScript.Arguments.Count <> 1 Then WScript.Quit 2
client = WScript.Arguments(0)
If client <> "Claude" Then WScript.Quit 2
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
Set shell = CreateObject("WScript.Shell")
repair = fso.BuildPath(root, "windows\Auto-Reconcile.ps1")
systemFolder = fso.GetParentFolderName(WScript.FullName)
ps = fso.BuildPath(systemFolder, "WindowsPowerShell\v1.0\powershell.exe")
Set env = shell.Environment("PROCESS")
env("PATH") = systemFolder & ";" & fso.GetParentFolderName(systemFolder)
env("PSModulePath") = fso.BuildPath(systemFolder, "WindowsPowerShell\v1.0\Modules")
env("COR_ENABLE_PROFILING") = "0"
' The reconciler pins new identities, verifies WFP and spawns AISLiteNative
' under a single cross-task startup mutex. Never bypass it on failure.
command = Chr(34) & ps & Chr(34) & " -NoProfile -NonInteractive -ExecutionPolicy Bypass -File " & _
          Chr(34) & repair & Chr(34) & " -Client " & client
rc = shell.Run(command, 0, True)
WScript.Quit rc
