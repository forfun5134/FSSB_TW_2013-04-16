import struct, sys, os
MAGIC=0x4E464750  # 'PGFN' LE
ICUS=0x53554349   # 'ICUS' LE  (1398096713)

def parse(path):
    d=open(path,'rb').read()
    r={'size':len(d)}
    magic,ver,f3,f4,f5,f6,count=struct.unpack_from('<7I',d,0)
    r.update(magic=hex(magic),ver=ver,f3=f3,f4=f4,f5=f5,f6=f6,count=count)
    pos=28
    entries=[]
    ok=True
    for i in range(count):
        nl,st,sz,en=struct.unpack_from('<4I',d,pos)
        hdr=pos
        name=d[pos+16:pos+16+nl]
        nm=name.split(b'\x00')[0].decode('latin1')
        entries.append({'name':nm,'nl':nl,'off':st,'size':sz,'end':en,
                        'hdr_pos':hdr,'data_ok':(en==st+sz and st+sz<=len(d))})
        if en!=st+sz or st+sz>len(d): ok=False
        pos=en  # next header directly follows data
    r['entries']=entries
    r['dir_end']=pos
    r['bounds_ok']=ok
    tail_magic,tver,t1,t2=struct.unpack_from('<4I',d,len(d)-16)
    r['tail']=(hex(tail_magic),tver,t1,t2)
    r['tail_is_icus']=(tail_magic==ICUS)
    r['max_entry_end']=max((e['end'] for e in entries), default=0)
    locs=[]; idx=0
    while True:
        i=d.find(b'ICUS',idx)
        if i<0: break
        locs.append(i); idx=i+1
    r['icus_locs']=locs
    return r

if __name__=='__main__':
    for f in sys.argv[1:]:
        r=parse(f)
        print("== %s size=%d =="%(f,r['size']))
        print(" magic=%s ver=%d f3=%d f4=%d f5=%d f6=%d count=%d bounds_ok=%s"%(r['magic'],r['ver'],r['f3'],r['f4'],r['f5'],r['f6'],r['count'],r['bounds_ok']))
        print(" dir_end=%d max_entry_end=%d tail=%s icus_locs=%s"%(r['dir_end'],r['max_entry_end'],r['tail'],r['icus_locs'][:8]))
        for e in r['entries'][:5]:
            print("   %-28s nl=%-3d off=%-8d size=%-8d end=%-8d ok=%s"%(e['name'],e['nl'],e['off'],e['size'],e['end'],e['data_ok']))
        if r['count']>5: print("   ... %d more"%(r['count']-5))
