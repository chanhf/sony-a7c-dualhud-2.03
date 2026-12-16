s=open(r"D:\fw203\level_histo\a7c-dualhud\tools\poll11.py",encoding="utf-8").read()
s=s.replace('''                elif fid == 7:
                    print("  >> fid7 MW_del this=0x%08X lr=0x%08X r1=0x%08X (seq_abs=%d)"
                          % (this, arg, seq, seq_abs), flush=True)''','''                elif fid == 7:
                    print("  >> fid7 MW_del this=0x%08X lr=0x%08X r1=0x%08X (seq_abs=%d)"
                          % (this, arg, seq, seq_abs), flush=True)
                elif fid == 8:
                    print("  >> fid8 MW_dtor this=0x%08X lr=0x%08X ret=0x%08X (seq_abs=%d)"
                          % (this, arg, seq, seq_abs), flush=True)''')
# 计数读取扩到 8 个
s=s.replace('c = struct.unpack_from("<6I", h, 8)','c = struct.unpack_from("<8I", h, 8)')
s=s.replace('''            print("%6.1fs total=%d cast=%d setA=%d feed=%d wrap=%d dtor=%d dfull=%d"
                  % (time.time() - t0, total, c[0], c[1], c[2], c[3], c[4], c[5]), flush=True)''','''            print("%6.1fs total=%d cast=%d setA=%d feed=%d wrap=%d dtor=%d dfull=%d mwdel=%d mwdtor=%d"
                  % (time.time() - t0, total, c[0], c[1], c[2], c[3], c[4], c[5], c[6], c[7]), flush=True)''')
open(r"D:\fw203\level_histo\a7c-dualhud\tools\poll12.py","w",encoding="utf-8").write(s)
print("ok", "fid == 8" in s, "<8I" in s)
