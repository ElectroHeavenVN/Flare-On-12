Write-Output "state: $(([System.IO.File]::ReadAllBytes('ntfsm.exe:state') | ForEach-Object { $_.ToString("X2") }) -join " ")"
Write-Output "input: $(([System.IO.File]::ReadAllBytes('ntfsm.exe:input') | ForEach-Object { $_.ToString("X2") }) -join " ")"
Write-Output "position: $(([System.IO.File]::ReadAllBytes('ntfsm.exe:position') | ForEach-Object { $_.ToString("X2") }) -join " ")"
Write-Output "transitions: $(([System.IO.File]::ReadAllBytes('ntfsm.exe:transitions') | ForEach-Object { $_.ToString("X2") }) -join " ")"