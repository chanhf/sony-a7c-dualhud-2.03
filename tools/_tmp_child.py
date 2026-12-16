import struct, pathlib
u = pathlib.Path(r"D:\fw203\level_histo\a7c-dualhud\fw\viewStlrec.uxc").read_bytes()
cnt=u[0x0C]; base=0x10+cnt*2+6
def rec(slot):
    val=struct.unpack_from("<H",u,0x10+slot*2)[0]; off=base+val*4
    return off, u[off:off+struct.unpack_from("<I",u,off+0x20)[0]]
for slot in (0x2A,0x29,0x35,0x37,0x28,0x32):
    off,r=rec(slot)
    print("slot 0x%02X len=%d  含 8a6a3eeb: %s  含 064a2ef8: %s" % (
        slot, len(r), r.find(struct.pack("<I",0x8A6A3EEB))>=0, r.find(struct.pack("<I",0x064A2EF8))>=0))
