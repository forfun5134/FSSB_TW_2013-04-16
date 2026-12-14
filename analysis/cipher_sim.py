import struct, random
M=0xFFFFFFFF

def init_state(skey, ckey):
    K=(skey^ckey)&M
    A=(K^0xAAAAAAAA)&M
    B=(K^0x55555555)&M
    st={}
    st['K']=K
    # client encode keystream state (mirrored by SERVER DECODE)
    st['E92']=(A>>5)&0xFF
    st['E94']=(A>>9)&0xFFFF
    st['E100']=(A>>17)&0xFF
    st['E104']=(((A<<11)&M)|(ckey>>21))&M
    st['enc_inc']=[5,1,9,1023]     # 248,250,252,264
    st['enc_ctr']=((K&0xFFF)^0xCCC)&M
    # client decode keystream state (mirrored by SERVER ENCODE)
    st['D116']=(B>>3)&0xFF
    st['D118']=(B>>7)&0xFFFF
    st['D120']=(B>>2)&0xFF
    st['D132']=(((B<<27)&M)|(skey>>5))&M
    st['dec_inc']=[31,12,3,11]     # 268,270,276,280
    st['dec_ctr']=(K&0xFFF)&M
    return st

def kstream_apply(buf, off, n, k32, k8a, k16, k8b):
    """XOR payload region buf[off:off+n] with 4-byte keystream + tail."""
    i=off; rem=n
    while rem>=8:
        struct.pack_into('<I',buf,i,struct.unpack_from('<I',buf,i)[0]^k32)
        struct.pack_into('<I',buf,i+4,struct.unpack_from('<I',buf,i+4)[0]^k32)
        i+=8; rem-=8
    if rem>=4:
        struct.pack_into('<I',buf,i,struct.unpack_from('<I',buf,i)[0]^k32)
        i+=4; rem-=4
    if rem==1:
        buf[i]^=k8a
    elif rem==2:
        struct.pack_into('<H',buf,i,struct.unpack_from('<H',buf,i)[0]^k16)
    elif rem==3:
        struct.pack_into('<H',buf,i,struct.unpack_from('<H',buf,i)[0]^k16)
        buf[i+2]^=k8b

def client_encode(st, op, payload):
    """sub_C72AF0 -> sub_C78BA0 (client->server). Returns wire bytes."""
    buf=bytearray(8+len(payload))
    struct.pack_into('<H',buf,4,op)
    struct.pack_into('<H',buf,6,len(payload))
    buf[8:]=payload
    # sub_C78E90: enc_ctr += 1; S = enc_ctr ^ K
    st['enc_ctr']=(st['enc_ctr']+1)&M
    S=(st['enc_ctr']^st['K'])&M
    # XOR opcode word & len word with E94
    opx=op ^ st['E94']
    lenx=len(payload) ^ st['E94']
    b4=opx&0xFF; b5=(opx>>8)&0xFF
    b6=lenx&0xFF; b7=(lenx>>8)&0xFF
    s=[ (S>>(8*k))&0xFF for k in range(4) ]
    h=[s[0], b4, s[2], s[1], b7, s[3], b5, b6]
    buf[0:8]=bytes(h)
    # payload
    kstream_apply(buf, 8, len(payload), st['E104'], st['E92'], st['E94'], st['E100'])
    # increments
    st['E92']=(st['E92']+st['enc_inc'][0])&0xFF; st['enc_inc'][0]=(st['enc_inc'][0]+1)&0xFF
    st['E94']=(st['E94']+st['enc_inc'][1])&0xFFFF; st['enc_inc'][1]=(st['enc_inc'][1]+1)&0xFFFF
    st['E100']=(st['E100']+st['enc_inc'][2])&0xFF; st['enc_inc'][2]=(st['enc_inc'][2]+1)&0xFF
    st['E104']=(st['E104']+st['enc_inc'][3])&M; st['enc_inc'][3]=(st['enc_inc'][3]+1)&M
    return bytes(buf)

def server_decode(st, wire):
    """Mirror of client_encode. Returns (op, payload)."""
    w=wire
    s0,s1,s2,s3 = w[0], w[3], w[2], w5 if False else w[5]
    S = s0 | (s1<<8) | (s2<<16) | (s3<<24)
    st['enc_ctr']=(st['enc_ctr']+1)&M
    assert S == ((st['enc_ctr']^st['K'])&M), "sequence mismatch"
    opx = w[1] | (w[6]<<8)
    op = opx ^ st['E94']
    lenx = w[7] | (w[4]<<8)
    ln = lenx ^ st['E94']
    payload = bytearray(w[8:8+ln])
    kstream_apply(payload, 0, ln, st['E104'], st['E92'], st['E94'], st['E100'])
    st['E92']=(st['E92']+st['enc_inc'][0])&0xFF; st['enc_inc'][0]=(st['enc_inc'][0]+1)&0xFF
    st['E94']=(st['E94']+st['enc_inc'][1])&0xFFFF; st['enc_inc'][1]=(st['enc_inc'][1]+1)&0xFFFF
    st['E100']=(st['E100']+st['enc_inc'][2])&0xFF; st['enc_inc'][2]=(st['enc_inc'][2]+1)&0xFF
    st['E104']=(st['E104']+st['enc_inc'][3])&M; st['enc_inc'][3]=(st['enc_inc'][3]+1)&M
    return op, bytes(payload)

def server_encode(st, op, payload):
    """Craft wire that client_decode(sub_C78740) accepts."""
    st['dec_ctr']=(st['dec_ctr']+1)&M
    tag=(st['dec_ctr']^st['K'])&M
    w3=tag&0xFF; w7=(tag>>8)&0xFF; w1=(tag>>16)&0xFF; w5=(tag>>24)&0xFF
    opx=op ^ st['D118']
    w6=opx&0xFF; w0=(opx>>8)&0xFF
    lenx=len(payload) ^ st['D118']
    w2=lenx&0xFF; w4=(lenx>>8)&0xFF
    buf=bytearray(8+len(payload))
    buf[0]=w0; buf[1]=w1; buf[2]=w2; buf[3]=w3; buf[4]=w4; buf[5]=w5; buf[6]=w6; buf[7]=w7
    buf[8:]=payload
    kstream_apply(buf, 8, len(payload), st['D132'], st['D116'], st['D118'], st['D120'])
    st['D116']=(st['D116']+st['dec_inc'][0])&0xFF; st['dec_inc'][0]=(st['dec_inc'][0]+1)&0xFF
    st['D118']=(st['D118']+st['dec_inc'][1])&0xFFFF; st['dec_inc'][1]=(st['dec_inc'][1]+1)&0xFFFF
    st['D120']=(st['D120']+st['dec_inc'][2])&0xFF; st['dec_inc'][2]=(st['dec_inc'][2]+1)&0xFF
    st['D132']=(st['D132']+st['dec_inc'][3])&M; st['dec_inc'][3]=(st['dec_inc'][3]+1)&M
    return bytes(buf)

def client_decode(st, wire):
    """Mirror of sub_C78740 + sub_C78660 + sub_C78E50. Returns (op,payload)."""
    w=wire
    tag = w[3] | (w[7]<<8) | (w[1]<<16) | (w[5]<<24)
    st['dec_ctr']=(st['dec_ctr']+1)&M
    assert st['dec_ctr'] == ((st['K']^tag)&M), "tag mismatch"
    op = ((w[6] | (w[0]<<8)) ^ st['D118']) & 0xFFFF
    ln = ((w[2] | (w[4]<<8)) ^ st['D118']) & 0xFFFF
    payload=bytearray(w[8:8+ln])
    kstream_apply(payload,0,ln, st['D132'], st['D116'], st['D118'], st['D120'])
    st['D116']=(st['D116']+st['dec_inc'][0])&0xFF; st['dec_inc'][0]=(st['dec_inc'][0]+1)&0xFF
    st['D118']=(st['D118']+st['dec_inc'][1])&0xFFFF; st['dec_inc'][1]=(st['dec_inc'][1]+1)&0xFFFF
    st['D120']=(st['D120']+st['dec_inc'][2])&0xFF; st['dec_inc'][2]=(st['dec_inc'][2]+1)&0xFF
    st['D132']=(st['D132']+st['dec_inc'][3])&M; st['dec_inc'][3]=(st['dec_inc'][3]+1)&M
    return op, bytes(payload)

if __name__=='__main__':
    random.seed(1)
    for trial in range(4):
        skey=random.getrandbits(32); ckey=random.getrandbits(32)
        c=init_state(skey,ckey); s=init_state(skey,ckey)
        ok=True
        for i in range(6):
            op=random.choice([1000,1007,6500,20005])
            pay=bytes(random.getrandbits(8) for _ in range(random.randint(0,40)))
            wire=client_encode(c,op,pay)
            op2,pay2=server_decode(s,wire)
            if (op2,pay2)!=(op,pay): ok=False; print("C->S FAIL",i,op,op2,len(pay),len(pay2))
            op3=random.choice([1000,1007,6500,20005])
            pay3=bytes(random.getrandbits(8) for _ in range(random.randint(0,40)))
            wire2=server_encode(s,op3,pay3)
            op4,pay4=client_decode(c,wire2)
            if (op4,pay4)!=(op3,pay3): ok=False; print("S->C FAIL",i,op3,op4,len(pay3),len(pay4))
        print("trial",trial,"ALL OK" if ok else "FAILED")
