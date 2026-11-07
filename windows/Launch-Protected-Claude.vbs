Set shell = CreateObject("WScript.Shell")
rc = shell.Run("schtasks.exe /Run /TN ""\AISLite-Protected-Claude""", 0, True)
If rc <> 0 Then MsgBox "Launch request failed. See Lite logs.", 16, "AI Switcher Lite"