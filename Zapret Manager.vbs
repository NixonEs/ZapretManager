Set fso = CreateObject("Scripting.FileSystemObject")
baseDir = fso.GetParentFolderName(WScript.ScriptFullName)
Set sh = CreateObject("Shell.Application")
pythonw = baseDir & "\.venv\Scripts\pythonw.exe"
script = """" & baseDir & "\run_gui.pyw"""
sh.ShellExecute pythonw, script, baseDir, "runas", 1
