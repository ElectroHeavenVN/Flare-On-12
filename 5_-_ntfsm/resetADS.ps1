[System.IO.File]::WriteAllBytes('ntfsm.exe:state', [byte[]](0xFF)*8)
[System.IO.File]::WriteAllBytes('ntfsm.exe:input', [byte[]](0x00)*16)
[System.IO.File]::WriteAllBytes('ntfsm.exe:position', [byte[]](0x00)*8)
[System.IO.File]::WriteAllBytes('ntfsm.exe:transitions', [byte[]](0x00)*8)