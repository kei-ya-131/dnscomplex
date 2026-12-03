from pathlib import Path
import os
path=Path('/usr/local/libexec/dnscomplex-lan-alias')
backup=Path('/root/dc-systemd-d688/original-lan-alias')
source=path.read_text()
assert not backup.exists()
backup.write_text(source)
match='flush chain inet dnscomplex_binding_switch forward\n'
assert source.count(match)==1
staged=path.with_name('.dc-parallel-lan-alias')
staged.write_text(source.replace(match, match + 'add rule inet dnscomplex_binding_switch forward iifname "{interface}" oifname "dc-fixed0" meta mark 0x20000000 ct label 127 counter return\n'))
staged.chmod(0o755)
os.replace(staged,path)
