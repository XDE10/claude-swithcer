Option Explicit
Dim shell, fso, root, client, command
If WScript.Arguments.Count <> 1 Then WScript.Quit 2
client = WScript.Arguments(0)
If client <> "Claude" And client <> "Kiro" Then WScript.Quit 2
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
Set shell = CreateObject("WScript.Shell")
command = Chr(34) & fso.BuildPath(root, "bin\AISLiteNative.exe") & Chr(34) & " " & client
shell.Run command, 0, False
