/**
 * Egern 网上国网（国家电网）小组件 · Hark 液态玻璃版 v2（App 协议直连）
 * 版式参考 jadkg/egern「南方电网小组件」：余额 / 昨日 / 本月 / 上月 + 近日用电柱状图。
 * 数据：直接按网上国网 Android App 3.2.3 协议登录查询（SM2/SM3/SM4 加密 + Turing 设备令牌），不经过任何第三方网关。
 *   协议与设备令牌算法移植自 stevenjoezhang/hass-state-grid（MIT License, Copyright (c) 2026 stevenjoezhang）。
 * 环境变量：SGCC_USERNAME / SGCC_PASSWORD（网上国网账号密码）、SGCC_SMS（新设备短信验证码，提示时再填）、
 *          SGCC_ACCOUNT（多户号时填户号或尾号，或 #2 表示第 2 个；不同小组件可在小组件环境变量里各填一个）、SGCC_POLICY（请求策略，默认 DIRECT）、SGCC_REFRESH（刷新间隔小时，默认 6）、SGCC_TIERS（阶梯年用电分界，北京默认 2880,4800）。
 */

// 会话、验证码、缓存按登录手机号分开存，多个账号的小组件互不覆盖
const SG_VER = '20261225-1535';
function uk(base, user) { return `${base}_${md5hex(String(user)).slice(0, 8)}`; }
const K = { data: 'sgcc_hark_data2', err: 'sgcc_hark_err2', lock: 'sgcc_hark_lock', dev: 'sgcc_app_dev', sess: 'sgcc_app_sess', sms: 'sgcc_app_sms', loginBlock: 'sgcc_app_loginblock' };

function clean(v) { return String(v == null ? '' : v).trim(); }
function num(v) { if (typeof v === 'number') return Number.isFinite(v) ? v : NaN; const n = Number(String(v == null ? '' : v).replace(/[^\d.-]/g, '')); return Number.isFinite(n) && String(v == null ? '' : v).trim() !== '' ? n : NaN; }

/* ==================== 加密 ==================== */
// 纯 JS 国网 App 协议加密核心（移植自 MIT 项目 stevenjoezhang/hass-state-grid）
// 原 Copyright (c) 2026 stevenjoezhang, MIT License.
function utf8enc(s){const o=[];for(let i=0;i<s.length;i++){let c=s.charCodeAt(i);if(c>=0xd800&&c<0xdc00&&i+1<s.length){const d=s.charCodeAt(i+1);if(d>=0xdc00&&d<0xe000){c=0x10000+((c-0xd800)<<10)+(d-0xdc00);i++;}}if(c<0x80)o.push(c);else if(c<0x800)o.push(0xc0|(c>>6),0x80|(c&63));else if(c<0x10000)o.push(0xe0|(c>>12),0x80|((c>>6)&63),0x80|(c&63));else o.push(0xf0|(c>>18),0x80|((c>>12)&63),0x80|((c>>6)&63),0x80|(c&63));}return new Uint8Array(o);}
function utf8dec(b){let s='';for(let i=0;i<b.length;){const c=b[i++];let cp;if(c<0x80)cp=c;else if(c<0xe0)cp=((c&31)<<6)|(b[i++]&63);else if(c<0xf0){cp=((c&15)<<12)|((b[i++]&63)<<6)|(b[i++]&63);}else{cp=((c&7)<<18)|((b[i++]&63)<<12)|((b[i++]&63)<<6)|(b[i++]&63);}if(cp>0xffff){cp-=0x10000;s+=String.fromCharCode(0xd800+(cp>>10),0xdc00+(cp&1023));}else s+=String.fromCharCode(cp);}return s;}
function u8(x){ if(x instanceof Uint8Array) return x; if(typeof x==='string') return utf8enc(x); return new Uint8Array(x);}
function toHex(b){let s='';for(let i=0;i<b.length;i++)s+=b[i].toString(16).padStart(2,'0');return s;}
function fromHex(h){const b=new Uint8Array(h.length/2);for(let i=0;i<b.length;i++)b[i]=parseInt(h.substr(i*2,2),16);return b;}
function rotl(x,n){n&=31;return ((x<<n)|(x>>>(32-n)))>>>0;}

/* ===== MD5 ===== */
function md5(input){
  const msg=u8(input);
  const S=[7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
  const Kt=[];for(let i=0;i<64;i++)Kt[i]=(Math.floor(Math.abs(Math.sin(i+1))*4294967296))>>>0;
  const ml=msg.length;const bl=ml*8;
  const withpad=((ml+8)>>6)+1;const buf=new Uint8Array(withpad*64);
  buf.set(msg);buf[ml]=0x80;const dv=new DataView(buf.buffer);
  dv.setUint32(buf.length-8,bl>>>0,true);dv.setUint32(buf.length-4,Math.floor(bl/4294967296)>>>0,true);
  let a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;
  for(let off=0;off<buf.length;off+=64){
    const M=[];for(let i=0;i<16;i++)M[i]=dv.getUint32(off+i*4,true);
    let A=a0,B=b0,C=c0,D=d0;
    for(let i=0;i<64;i++){let F,g;
      if(i<16){F=(B&C)|((~B>>>0)&D);g=i;}
      else if(i<32){F=(D&B)|((~D>>>0)&C);g=(5*i+1)&15;}
      else if(i<48){F=B^C^D;g=(3*i+5)&15;}
      else{F=C^(B|(~D>>>0));g=(7*i)&15;}
      F=(F+A+Kt[i]+M[g])>>>0;A=D;D=C;C=B;B=(B+rotl(F,S[i]))>>>0;
    }
    a0=(a0+A)>>>0;b0=(b0+B)>>>0;c0=(c0+C)>>>0;d0=(d0+D)>>>0;
  }
  const out=new Uint8Array(16);const o=new DataView(out.buffer);
  o.setUint32(0,a0,true);o.setUint32(4,b0,true);o.setUint32(8,c0,true);o.setUint32(12,d0,true);
  return out;
}
const md5hex=x=>toHex(md5(x));

/* ===== SHA-256 / HMAC ===== */
function sha256(input){
  const msg=u8(input);
  const K=[0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  let H=[0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const ml=msg.length;const bl=ml*8;
  const withpad=((ml+8)>>6)+1;const buf=new Uint8Array(withpad*64);
  buf.set(msg);buf[ml]=0x80;const dv=new DataView(buf.buffer);
  dv.setUint32(buf.length-4,bl>>>0);dv.setUint32(buf.length-8,Math.floor(bl/4294967296)>>>0);
  const w=new Array(64);
  for(let off=0;off<buf.length;off+=64){
    for(let i=0;i<16;i++)w[i]=dv.getUint32(off+i*4);
    for(let i=16;i<64;i++){const s0=rotl(w[i-15],25)^rotl(w[i-15],14)^(w[i-15]>>>3);const s1=rotl(w[i-2],15)^rotl(w[i-2],13)^(w[i-2]>>>10);w[i]=(w[i-16]+s0+w[i-7]+s1)>>>0;}
    let [a,b,c,d,e,f,g,h]=H;
    for(let i=0;i<64;i++){const S1=rotl(e,26)^rotl(e,21)^rotl(e,7);const ch=(e&f)^((~e>>>0)&g);const t1=(h+S1+ch+K[i]+w[i])>>>0;const S0=rotl(a,30)^rotl(a,19)^rotl(a,10);const maj=(a&b)^(a&c)^(b&c);const t2=(S0+maj)>>>0;h=g;g=f;f=e;e=(d+t1)>>>0;d=c;c=b;b=a;a=(t1+t2)>>>0;}
    H=[(H[0]+a)>>>0,(H[1]+b)>>>0,(H[2]+c)>>>0,(H[3]+d)>>>0,(H[4]+e)>>>0,(H[5]+f)>>>0,(H[6]+g)>>>0,(H[7]+h)>>>0];
  }
  const out=new Uint8Array(32);const o=new DataView(out.buffer);
  for(let i=0;i<8;i++)o.setUint32(i*4,H[i]);
  return out;
}
function hmacSha256(key,msg){
  key=u8(key);msg=u8(msg);
  if(key.length>64)key=sha256(key);
  const k=new Uint8Array(64);k.set(key);
  const ip=new Uint8Array(64),op=new Uint8Array(64);
  for(let i=0;i<64;i++){ip[i]=k[i]^0x36;op[i]=k[i]^0x5c;}
  const inner=sha256(concat(ip,msg));
  return sha256(concat(op,inner));
}
function concat(...arrs){let n=0;for(const a of arrs)n+=a.length;const o=new Uint8Array(n);let p=0;for(const a of arrs){o.set(a,p);p+=a.length;}return o;}

/* ===== SM3 ===== */
function sm3(input){
  const m=u8(input);const len=m.length;const bitLen=len*8;
  const padLen=((len%64)<56?56:120)-(len%64);
  const buf=new Uint8Array(len+padLen+8);buf.set(m);buf[len]=0x80;
  const dv=new DataView(buf.buffer);
  dv.setUint32(buf.length-4,bitLen>>>0);dv.setUint32(buf.length-8,Math.floor(bitLen/4294967296)>>>0);
  let V=[0x7380166f,0x4914b2b9,0x172442d7,0xda8a0600,0xa96f30bc,0x163138aa,0xe38dee4d,0xb0fb0e4e];
  for(let b=0;b<buf.length;b+=64){
    const W=new Array(68),W1=new Array(64);
    for(let i=0;i<16;i++)W[i]=dv.getUint32(b+i*4);
    for(let i=16;i<68;i++){const x=W[i-16]^W[i-9]^rotl(W[i-3],15);W[i]=(x^rotl(x,15)^rotl(x,23)^rotl(W[i-13],7)^W[i-6])>>>0;}
    for(let i=0;i<64;i++)W1[i]=(W[i]^W[i+4])>>>0;
    let [A,B,C,D,E,F,G,H]=V;
    for(let j=0;j<64;j++){const Tj=j<16?0x79cc4519:0x7a879d8a;const SS1=rotl((rotl(A,12)+E+rotl(Tj,j))>>>0,7);const SS2=(SS1^rotl(A,12))>>>0;const FF=j<16?(A^B^C):((A&B)|(A&C)|(B&C));const GG=j<16?(E^F^G):((E&F)|((~E>>>0)&G));const TT1=(FF+D+SS2+W1[j])>>>0;const TT2=(GG+H+SS1+W[j])>>>0;D=C;C=rotl(B,9);B=A;A=TT1;H=G;G=rotl(F,19);F=E;E=(TT2^rotl(TT2,9)^rotl(TT2,17))>>>0;}
    V=[(V[0]^A)>>>0,(V[1]^B)>>>0,(V[2]^C)>>>0,(V[3]^D)>>>0,(V[4]^E)>>>0,(V[5]^F)>>>0,(V[6]^G)>>>0,(V[7]^H)>>>0];
  }
  const out=new Uint8Array(32);const o=new DataView(out.buffer);for(let i=0;i<8;i++)o.setUint32(i*4,V[i]);return out;
}
const sm3hex=x=>toHex(sm3(x));
// sm3 kdf: z is bytes
function sm3kdf(z,klen){let ct=1;let out=new Uint8Array(0);const n=Math.ceil(klen/32);for(let i=0;i<n;i++){const cnt=new Uint8Array(4);new DataView(cnt.buffer).setUint32(0,ct);out=concat(out,sm3(concat(z,cnt)));ct++;}return out.slice(0,klen);}

/* ===== SM4 ECB PKCS7 ===== */
const SM4_SBOX=fromHex('d690e9fecce13db716b614c228fb2c05 2b679a762abe04c3aa441326498606999c4250f491ef987a33540b43edcfac62 e4b31ca9c908e89580df94fa758f3fa6 4707a7fcf37317ba83593c19e6854fa8 686b81b27164da8bf8eb0f4b70569d35 1e240e5e6358d1a225227c3b01217887 d40046579fd327524c3602e7a0c4c89e eabf8ad240c738b5a3f7f2cef96115a1 e0ae5da49b341a55ad933230f58cb1e3 1df6e22e8266ca60c02923ab0d534e6f d5db3745defd8e2f03ff6a726d6c5b51 8d1baf92bbddbc7f11d95c411f105ad8 0ac13188a5cd7bbd2d74d012b8e5b4b0 8969974a0c96777e65b9f109c56ec684 18f07dec3adc4d2079ee5f3ed7cb3948'.replace(/\s/g,''));
const SM4_CK=[0x00070e15,0x1c232a31,0x383f464d,0x545b6269,0x70777e85,0x8c939aa1,0xa8afb6bd,0xc4cbd2d9,0xe0e7eef5,0xfc030a11,0x181f262d,0x343b4249,0x50575e65,0x6c737a81,0x888f969d,0xa4abb2b9,0xc0c7ced5,0xdce3eaf1,0xf8ff060d,0x141b2229,0x30373e45,0x4c535a61,0x686f767d,0x848b9299,0xa0a7aeb5,0xbcc3cad1,0xd8dfe6ed,0xf4fb0209,0x10171e25,0x2c333a41,0x484f565d,0x646b7279];
const SM4_FK=[0xa3b1bac6,0x56aa3350,0x677d9197,0xb27022dc];
function sm4tau(a){return ((SM4_SBOX[(a>>>24)&0xff]<<24)|(SM4_SBOX[(a>>>16)&0xff]<<16)|(SM4_SBOX[(a>>>8)&0xff]<<8)|SM4_SBOX[a&0xff])>>>0;}
function sm4L(b){return (b^rotl(b,2)^rotl(b,10)^rotl(b,18)^rotl(b,24))>>>0;}
function sm4Lp(b){return (b^rotl(b,13)^rotl(b,23))>>>0;}
function sm4Key(key){const MK=[];for(let i=0;i<4;i++)MK[i]=((key[i*4]<<24)|(key[i*4+1]<<16)|(key[i*4+2]<<8)|key[i*4+3])>>>0;const K=[MK[0]^SM4_FK[0],MK[1]^SM4_FK[1],MK[2]^SM4_FK[2],MK[3]^SM4_FK[3]];const rk=[];for(let i=0;i<32;i++){const t=(K[i+1]^K[i+2]^K[i+3]^SM4_CK[i])>>>0;const r=(K[i]^sm4Lp(sm4tau(t)))>>>0;K[i+4]=r;rk[i]=r;}return rk;}
function sm4Block(rk,inp,enc){let X=[((inp[0]<<24)|(inp[1]<<16)|(inp[2]<<8)|inp[3])>>>0,((inp[4]<<24)|(inp[5]<<16)|(inp[6]<<8)|inp[7])>>>0,((inp[8]<<24)|(inp[9]<<16)|(inp[10]<<8)|inp[11])>>>0,((inp[12]<<24)|(inp[13]<<16)|(inp[14]<<8)|inp[15])>>>0];for(let i=0;i<32;i++){const k=enc?rk[i]:rk[31-i];const t=(X[i+1]^X[i+2]^X[i+3]^k)>>>0;X[i+4]=(X[i]^sm4L(sm4tau(t)))>>>0;}const o=[X[35],X[34],X[33],X[32]];const out=new Uint8Array(16);for(let i=0;i<4;i++){out[i*4]=(o[i]>>>24)&0xff;out[i*4+1]=(o[i]>>>16)&0xff;out[i*4+2]=(o[i]>>>8)&0xff;out[i*4+3]=o[i]&0xff;}return out;}
function sm4EncryptEcb(data,key){const rk=sm4Key(key);const pad=16-(data.length%16);const buf=new Uint8Array(data.length+pad);buf.set(data);for(let i=data.length;i<buf.length;i++)buf[i]=pad;const out=new Uint8Array(buf.length);for(let i=0;i<buf.length;i+=16)out.set(sm4Block(rk,buf.subarray(i,i+16),true),i);return out;}
function sm4DecryptEcb(data,key){if(!data.length||data.length%16!==0)throw new SgError('net','国网响应解密失败');const rk=sm4Key(key);const out=new Uint8Array(data.length);for(let i=0;i<data.length;i+=16)out.set(sm4Block(rk,data.subarray(i,i+16),false),i);const pad=out[out.length-1];if(pad<1||pad>16||pad>out.length)throw new SgError('net','国网响应解密失败');for(let i=out.length-pad;i<out.length;i++)if(out[i]!==pad)throw new SgError('net','国网响应解密失败');return out.slice(0,out.length-pad);}
// App: key text 32 hex chars, uses first 16 ASCII bytes as key
function sm4KeyBytes(keyText){return u8(keyText.slice(0,16));}
function sm4EncryptHex(plain,keyText){return toHex(sm4EncryptEcb(u8(plain),sm4KeyBytes(keyText))).toUpperCase();}
function sm4DecryptHex(hex,keyText){return sm4DecryptEcb(fromHex(hex),sm4KeyBytes(keyText));}

/* ===== AES-256 ECB (check code) ===== */
// robust AES sbox
function aesSboxCompute(){const sbox=new Uint8Array(256);let p=1,q=1;do{p=p^(p<<1)^((p&0x80)?0x11b:0);p&=0xff;q^=q<<1;q^=q<<2;q^=q<<4;q&=0xff;if(q&0x80)q^=0x09;const xf=q^((q<<1)|(q>>>7))^((q<<2)|(q>>>6))^((q<<3)|(q>>>5))^((q<<4)|(q>>>4));sbox[p]=(xf^0x63)&0xff;}while(p!==1);sbox[0]=0x63;return sbox;}
const ASB=aesSboxCompute();
function aesExpand(key){const Nk=8,Nr=14,w=new Uint8Array(4*4*(Nr+1));w.set(key);const rcon=[0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36,0x6c,0xd8,0xab,0x4d];let i=Nk;const tmp=new Uint8Array(4);while(i<4*(Nr+1)){for(let k=0;k<4;k++)tmp[k]=w[(i-1)*4+k];if(i%Nk===0){const t=tmp[0];tmp[0]=ASB[tmp[1]]^rcon[i/Nk-1];tmp[1]=ASB[tmp[2]];tmp[2]=ASB[tmp[3]];tmp[3]=ASB[t];}else if(i%Nk===4){for(let k=0;k<4;k++)tmp[k]=ASB[tmp[k]];}for(let k=0;k<4;k++)w[i*4+k]=w[(i-Nk)*4+k]^tmp[k];i++;}return {w,Nr};}
function xtime(a){return ((a<<1)^((a&0x80)?0x11b:0))&0xff;}
function aesEncryptBlock(st,w,Nr){const s=st.slice();for(let k=0;k<16;k++)s[k]^=w[k];for(let r=1;r<Nr;r++){for(let k=0;k<16;k++)s[k]=ASB[s[k]];// shiftrows (column-major state: s[r+4c])
    aesShift(s);aesMix(s);for(let k=0;k<16;k++)s[k]^=w[r*16+k];}
  for(let k=0;k<16;k++)s[k]=ASB[s[k]];aesShift(s);for(let k=0;k<16;k++)s[k]^=w[Nr*16+k];return s;}
function aesShift(s){const t=[s[0],s[5],s[10],s[15],s[4],s[9],s[14],s[3],s[8],s[13],s[2],s[7],s[12],s[1],s[6],s[11]];for(let i=0;i<16;i++)s[i]=t[i];}
function aesMix(s){for(let c=0;c<4;c++){const o=c*4;const a0=s[o],a1=s[o+1],a2=s[o+2],a3=s[o+3];s[o]=xtime(a0)^(xtime(a1)^a1)^a2^a3;s[o+1]=a0^xtime(a1)^(xtime(a2)^a2)^a3;s[o+2]=a0^a1^xtime(a2)^(xtime(a3)^a3);s[o+3]=(xtime(a0)^a0)^a1^a2^xtime(a3);}}
function aes256EcbEncrypt(data,key){const {w,Nr}=aesExpand(key);const pad=16-(data.length%16);const buf=new Uint8Array(data.length+pad);buf.set(data);for(let i=data.length;i<buf.length;i++)buf[i]=pad;const out=new Uint8Array(buf.length);for(let i=0;i<buf.length;i+=16)out.set(aesEncryptBlock(buf.subarray(i,i+16),w,Nr),i);return out;}

/* ===== SM2 ===== */
const SM2_P=BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF');
const SM2_A=BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC');
const SM2_B=BigInt('0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93');
const SM2_GX=BigInt('0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7');
const SM2_GY=BigInt('0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0');
function mod(a,m){return ((a%m)+m)%m;}
function inv(a,m){let [old_r,r]=[mod(a,m),m];let [old_s,s]=[1n,0n];while(r!==0n){const q=old_r/r;[old_r,r]=[r,old_r-q*r];[old_s,s]=[s,old_s-q*s];}return mod(old_s,m);}
function ptAdd(P,Q){if(!P)return Q;if(!Q)return P;const [x1,y1]=P,[x2,y2]=Q;if(x1===x2&&mod(y1+y2,SM2_P)===0n)return null;let l;if(x1===x2&&y1===y2){l=mod((3n*x1*x1+SM2_A)*inv(2n*y1,SM2_P),SM2_P);}else{l=mod((y2-y1)*inv(mod(x2-x1,SM2_P),SM2_P),SM2_P);}const x3=mod(l*l-x1-x2,SM2_P);const y3=mod(l*(x1-x3)-y1,SM2_P);return [x3,y3];}
function ptMul(k,P){let R=null,N=P;while(k>0n){if(k&1n)R=ptAdd(R,N);N=ptAdd(N,N);k>>=1n;}return R;}
const G=[SM2_GX,SM2_GY];
function b32(n){let h=n.toString(16).padStart(64,'0');return fromHex(h);}
// encrypt 32-char key text ascii -> "04"+C1C3C2 hex (mode 1)
function sm2EncryptKey(keyText,serverPubHex){const msg=u8(keyText);let pub=serverPubHex;if(pub.length===130)pub=pub.slice(2);const px=BigInt('0x'+pub.slice(0,64)),py=BigInt('0x'+pub.slice(64));
  let k,C1,xy;do{k=BigInt('0x'+toHex(randomBytes(32)))%SM2_P;if(k===0n)continue;C1=ptMul(k,G);xy=ptMul(k,[px,py]);}while(!C1||!xy);
  const x2=b32(xy[0]),y2=b32(xy[1]);const t=sm3kdf(concat(x2,y2),msg.length);let ok=false;for(const b of t)if(b!==0){ok=true;break;}if(!ok)return sm2EncryptKey(keyText,serverPubHex);
  const C2=new Uint8Array(msg.length);for(let i=0;i<msg.length;i++)C2[i]=msg[i]^t[i];
  const C3=sm3(concat(x2,msg,y2));
  return '04'+toHex(concat(b32(C1[0]),b32(C1[1]),C3,C2));
}
function sm2DecryptKey(wrapHex,privHex){let w=wrapHex.toLowerCase().startsWith('04')?wrapHex.slice(2):wrapHex;const C1=[BigInt('0x'+w.slice(0,64)),BigInt('0x'+w.slice(64,128))];const C3=w.slice(128,192);const C2=fromHex(w.slice(192));const d=BigInt('0x'+privHex);const xy=ptMul(d,C1);const x2=b32(xy[0]),y2=b32(xy[1]);const t=sm3kdf(concat(x2,y2),C2.length);const M=new Uint8Array(C2.length);for(let i=0;i<C2.length;i++)M[i]=C2[i]^t[i];return M;}
function sm2DerivePub(privHex){const d=BigInt('0x'+privHex);const P=ptMul(d,G);return toHex(b32(P[0]))+toHex(b32(P[1]));}

/* ===== random ===== */
function randomBytes(n){if(typeof globalThis!=='undefined'&&globalThis.crypto&&globalThis.crypto.getRandomValues){const b=new Uint8Array(n);globalThis.crypto.getRandomValues(b);return b;}const b=new Uint8Array(n);for(let i=0;i<n;i++)b[i]=Math.floor(Math.random()*256);return b;}

/* ===== turing hash64 (BigInt) ===== */
const M64=(1n<<64n)-1n;const TMUL=0xC6A4A7935BD1E995n;
function u64(v){return v&M64;}
function mix47(v){v=u64(v);return u64(v^(v>>47n));}
function turingHash64(data,seed){data=u8(data);const length=BigInt(data.length);let state=u64(u64(length*TMUL)^BigInt(seed>>>0));const blocks=data.length>>3;for(let i=0;i<blocks;i++){let word=0n;for(let j=7;j>=0;j--)word=(word<<8n)|BigInt(data[i*8+j]);word=u64(mix47(u64(word*TMUL))*TMUL);state=u64((word^state)*TMUL);}const tail=data.subarray(blocks*8);if(tail.length>=7)state^=BigInt(tail[6])<<48n;if(tail.length>=6)state^=BigInt(tail[5])<<40n;if(tail.length>=5)state^=BigInt(tail[4])<<32n;if(tail.length>=4)state^=BigInt(tail[3])<<24n;if(tail.length>=3)state^=BigInt(tail[2])<<16n;if(tail.length>=2)state^=0x118727C03FB9FFC6n&(BigInt(tail[1])<<8n);if(tail.length>=1){state^=BigInt(tail[0]);state=u64(state*TMUL);}state=mix47(state);state=u64(state*TMUL);return mix47(state);}

/* ===== XXTEA (Quarenden.a with embedded length) ===== */
const DELTA=0x9E3779B9;
function _xxteaKey(keyBytes){let material=keyBytes&&keyBytes.length?keyBytes:u8('DFG#$%^#%$RGHR(&*M<><');if(material.length>16)material=md5(material);const m=new Uint8Array(16);m.set(material.subarray(0,16));const dv=new DataView(m.buffer);return [dv.getUint32(0,true),dv.getUint32(4,true),dv.getUint32(8,true),dv.getUint32(12,true)];}
function _mx(sum,y,z,p,e,key){return (((((z>>>5)^((y<<2)>>>0))>>>0)+(((y>>>3)^((z<<4)>>>0))>>>0))>>>0 ^ ((((y^sum)>>>0)+((z^key[(p&3)^e])>>>0))>>>0))>>>0;}
function xxteaEncrypt(plain,keyBytes){if(!plain.length)return plain;const count=((plain.length/4)|0)+(plain.length%4===0?1:2);const values=new Array(count).fill(0);for(let i=0;i<plain.length;i++)values[i>>2]=(values[i>>2]|(plain[i]<<((i%4)*8)))>>>0;values[count-1]=plain.length;const n=count-1;const key=_xxteaKey(keyBytes);let rounds=6+((52/(n+1))|0);let total=0;let z=values[n];while(rounds){total=(total+DELTA)>>>0;const e=(total>>>2)&3;for(let p=0;p<n;p++){const y=values[p+1];values[p]=(values[p]+_mx(total,y,z,p,e,key))>>>0;z=values[p];}const y=values[0];values[n]=(values[n]+_mx(total,y,z,n,e,key))>>>0;z=values[n];rounds--;}const out=new Uint8Array(count*4);const dv=new DataView(out.buffer);for(let i=0;i<count;i++)dv.setUint32(i*4,values[i],true);return out;}

/* ===== RSA PKCS1 v1.5 (Turing public key) ===== */
const RSA_N=BigInt('0xb595f83a8a0ee3c16261addfc3353e7e13c73b762c3013f53225752a9fa8b0d0c33ed7f810f0a3bb323be5e6bef036eaf2e41e0975accd2a565161f573617492197904e0b30cbc9dd7aea2e079e1de3596dcf36ef444e1f3569987d737e7753e7367e893f9cf71ea661a6de3977199adcc6937dff6c1870297eb744d6473f8fb93367d17f3f51fe229e6c5424359c95985aa3ca18299334f6b1fa2d16198accc057d1e93b76fd385774fbf040453a9dfaa51b7ce6cc8778c6bc84148ec6e9213fadb4f96a4b84728953d4546d60c98b92fbf5cd5db079f4c90c968ac8ce3edeb2f0bde85e4e6399ca97b86faee15f1ef1296e8e0e2f88e6bde00c520bb871225');
const RSA_E=65537n;
function modpow(b,e,m){let r=1n;b%=m;while(e>0n){if(e&1n)r=(r*b)%m;e>>=1n;b=(b*b)%m;}return r;}
function rsaEncrypt(message){const size=256;const ps=size-message.length-3;const pad=new Uint8Array(ps);let f=0;while(f<ps){const r=randomBytes(ps);for(let i=0;i<r.length&&f<ps;i++)if(r[i]!==0)pad[f++]=r[i];}const enc=concat(new Uint8Array([0,2]),pad,new Uint8Array([0]),message);const c=modpow(BigInt('0x'+toHex(enc)),RSA_E,RSA_N);return b256(c,size);}
function b256(n,size){let h=n.toString(16).padStart(size*2,'0');return fromHex(h);}

/* ===== deflate (stored blocks) + zlib wrapper ===== */
function adler32(data){let a=1,b=0;for(let i=0;i<data.length;i++){a=(a+data[i])%65521;b=(b+a)%65521;}return ((b<<16)|a)>>>0;}
function zlibCompressStored(data){const parts=[new Uint8Array([0x78,0x01])];let i=0;while(i<data.length){const len=Math.min(65535,data.length-i);const last=(i+len>=data.length)?1:0;const hdr=new Uint8Array(5);hdr[0]=last;hdr[1]=len&0xff;hdr[2]=(len>>8)&0xff;hdr[3]=(~len)&0xff;hdr[4]=((~len)>>8)&0xff;parts.push(hdr,data.subarray(i,i+len));i+=len;}const ad=adler32(data);parts.push(new Uint8Array([(ad>>>24)&0xff,(ad>>>16)&0xff,(ad>>>8)&0xff,ad&0xff]));return concat(...parts);}


/* ==================== Turing 设备令牌 ==================== */
const REF_NATIVE = {"21":"0","108":"5","7":"","10":"5939.59,5939.59","105":"100","14":"1080*2154","101":"0","152":"0","103":"0","104":"2","33":"33","11":"type=1:name=Goldfish 3-axis Accelerometer:vendor=The Android Open Source Project:resolution=2.480159E-4:,type=4:name=Goldfish 3-axis Gyroscope:vendor=The Android Open Source Project:resolution=0.001:,type=2:name=Goldfish 3-axis Magnetic field sensor:vendor=The Android Open Source Project:resolution=0.5:,type=5:name=Goldfish Light sensor:vendor=The Android Open Source Project:resolution=1.0:,type=6:name=Goldfish Pressure sensor:vendor=The Android Open Source Project:resolution=1.0:,","24":"sdk_gphone64_arm64","12":"","23":"google","8":"google/sdk_gphone64_arm64/emu64a:13/TE1A.240213.009/12342917:userdebug/dev-keys","13":"1000.0","25":"13","20":"0","100":"","22":"","102":"0","106":"","115":"","113":"0","114":"0","44":"","35":"","42":"Google","107":"com.sgcc.wsgw.cn_DAB5608ECD1ABEF80E5FA277CF3B8D50","200":"32,2,3,4,36,5,6,40,136,43,45,143,144,10002,19,10003","116":"","117":"1","45":"","118":"v4;-1_v6;-1","120":"rwxp;/apex/com.android.art/lib64/libart.so,rwxp;/apex/com.android.runtime/lib64/bionic/libdl.so,rwxp;/system/lib64/libz.so","121":"","122":"","135":"tmpfs:/dev:tmpfs:rw&seclabel&nosuid&relatime&mode=755,tmpfs:/mnt:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=755&gid=1000,/dev/fuse:/mnt/installer/0/emulated:fuse:rw&lazytime&nosuid&nodev&noexec&noatime&user_id=0&group_id=0&allow_other,/dev/block/platform/a003c00.virtio_mmio/by-name/metadata:/metadata:ext4:rw&seclabel&nosuid&nodev&noatime,tmpfs:/apex:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=755,tmpfs:/apex/apex-info-list.xml:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=755,/dev/fuse:/storage/emulated:fuse:rw&lazytime&nosuid&nodev&noexec&noatime&user_id=0&group_id=0&allow_other,tmpfs:/data/data:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=751,tmpfs:/data/user:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=751,tmpfs:/data/user_de:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=751,tmpfs:/data/misc/profiles/cur:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=751,tmpfs:/data/misc/profiles/ref:tmpfs:rw&seclabel&nosuid&nodev&noexec&relatime&mode=751,/dev/block/loop::13,/dev/block/dm::71","124":"","131":"0,0,Built-in Screen,1080x2220,131,1,0,","137":"-8233870966039513836:enforcing,7247450386580705748:0,3920320800439300925:T-Mobile","133":"android.content.pm.IPackageManager$Stub$Proxy,,","140":"0,0,,0,,","138":"5,1","149":"en-US","150":"Asia/Shanghai","151":"310260","9":"/dev/block/dm-0:802660,tmpfs:1006268,tmpfs:1006268,/dev/block/dm-4:98620,/dev/block/dm-3:2122372,/dev/block/dm-2:175392,tmpfs:1006268,/dev/block/loop4:784,","15":"Ring_Synth_04.ogg","46":"0","51":""};
const JAVA_CONST = {"2013":"/dev/qemu_pipe,/dev/vboxguest,/dev/vboxuser,/system/framework/org.lineageos.platform-res.apk,/system/lib/ccc,/dev/socket/baseband_genyd,/sys/class/misc/vboxguest,/system/priv-app/CMSettingsProvider,/system/lib64/ccc,/ueventd.ttVM_x86.rc,/init.ttVM_x86.rc,/system/lib/hw/sensors.vbox86.so,/hmdocker,/system/lib/libnemuVMprop.so,/system/bin/magiskpolicy,/system/bin/qemud,/ueventd.vbox86.rc,/system/bin/androVM_setprop,/dev/socket/genyd,/sys/module/vboxguest,/system/priv-app/LineageSettingsProvider,/system/lib/hw/gps.vbox86.so,/system/etc/init.buildroid.sh,/system/lib/hw/audio.primary.vbox86.so,/sys/qemu_trace,/sys/class/misc/vboxuser,/system/bin/mount.nemusf,/ueventd.andy.rc,/system/priv-app/vmos-pro-intent,/sys/module/vboxvideo,/system/lib/hw/gralloc.vbox86.so,/proc/device-tree/goldfish_pipe@a060000,/system/addon.d/50-lineage.sh,/system/priv-app/romex,/system/lib64/arm64/nb/libc.so,/dev/socket/qemud,/data/.bluestacks.prop,/ueventd.android_x86.rc,/.dockerenv,/system/bin/magisk,/system/lib64/libc.so,/system/lib64/.aa,/fstab.andy,/dev/apksafe_pipe,/fstab.vbox86,/ueventd.nox.rc,/init.nox.rc,/system/app/DotPapers,/system/lib/.aa,/init.goldfish.rc,/x86.prop,/dev/mumuvmmguest,/dev/mumuvmmuser,/proc/device-tree/virtio_mmio@a000000,/system/bin/nemuVM-nemu-service,/sys/module/vboxsf,/dev/goldfish_pipe,/system/lib/hw/camera.vbox86.so,/system/priv-app/MuMuAudio,/sys/devices/virtual/misc/vboxguest,/system/bin/androVM-prop,/sys/devices/virtual/misc/vboxuser,/system/addon.d/99-magisk.sh,/fstab.nox,/system/lib64/libriruloader.so,/fstab.ttVM_x86,/system/etc/mumu-configs,/init.vbox86.rc","2016":"com/wind/xpatch/proxy/XpatchProxyApplication,de/robv/android/xposed/XposedHelpers,com/wind/xposed/entry/XposedModuleEntry,com/bug/fuck/fuck","2017":"ro.boot.flash.locked,ro.boot.vbmeta.device_state,ro.boot.verifiedbootstate,ro.boot.veritymode,ro.boot.warranty_bit,ro.debuggable,ro.secure,ro.secureboot.lockstate,ro.vendor.boot.warranty_bit,ro.vendor.warranty_bit,ro.warranty_bit,vendor.boot.vbmeta.device_state,ro.lineage.device,ro.dotOS.device,ro.dalvik.vm.native.bridge,nemud.player_package,init.svc.nemuinit"};
const PKG='com.sgcc.wsgw.cn',CHANNEL='10000191',BUILD_MARKER='77F2B17A00A92C71';
/* ===== JCE writer ===== */
class Jce{constructor(){this.b=[];}
  head(tag,t){if(tag<15)this.b.push((tag<<4)|t);else{this.b.push(0xF0|t,tag);}}
  zero(tag){this.head(tag,12);}
  byte(tag,v){v=Number(v);if(v===0)this.zero(tag);else{this.head(tag,0);this.b.push(v&0xff);}}
  short(tag,v){v=Number(v);if(v>=-128&&v<=127)this.byte(tag,v);else{this.head(tag,1);this.b.push((v>>8)&0xff,v&0xff);}}
  int32(tag,v){v=Number(v);if(v>=-32768&&v<=32767)this.short(tag,v);else{this.head(tag,2);this.b.push((v>>>24)&0xff,(v>>>16)&0xff,(v>>>8)&0xff,v&0xff);}}
  int64(tag,v){const n=BigInt(v);if(n>=-2147483648n&&n<=2147483647n)this.int32(tag,Number(n));else{this.head(tag,3);let x=BigInt.asUintN(64,n);const o=[];for(let i=0;i<8;i++){o.unshift(Number(x&0xffn));x>>=8n;}this.b.push(...o);}}
  string(tag,v){const raw=typeof v==='string'?u8(v):v;if(raw.length<=255){this.head(tag,6);this.b.push(raw.length);}else{this.head(tag,7);const l=raw.length;this.b.push((l>>>24)&0xff,(l>>>16)&0xff,(l>>>8)&0xff,l&0xff);}for(let i=0;i<raw.length;i++)this.b.push(raw[i]);}
  mapIntStr(tag,entries){this.head(tag,8);this.int32(0,entries.length);for(const [k,v] of entries){this.int32(0,k);this.string(1,v);}}
  struct(tag,fields){this.head(tag,10);for(let i=0;i<fields.length;i++)this.b.push(fields[i]);this.head(0,11);}
  finish(){return new Uint8Array(this.b);}
}
/* ===== profile ===== */
const JAVA_PERF_ORDER=[133,138,140,-17,17,145,146,149,22,150,151,24,100,101,102,103,104,105,106,107,44,113,114,115,116,117,118,120,122,'s9'];
const JAVA_PERF_REF={133:0,138:1,140:0,'-17':0,17:1,145:0,146:0,149:0,22:1,150:0,151:0,24:0,100:6,101:114,102:0,103:0,104:0,105:0,106:3,107:0,44:0,113:2,114:1,115:1,116:0,117:0,118:0,120:8,122:0,s9:1};
const NATIVE_PERF_ORDER=[21,7,10,14,33,11,24,12,23,8,13,25,20,35,42,121,135,124,125,129,131,134,132,137,142,141,9,15,16];
const NATIVE_PERF_REF={21:1,7:0,10:3,14:0,33:0,11:0,24:0,12:0,23:0,8:0,13:0,25:0,20:0,35:0,42:0,121:1,135:2,124:0,125:0,129:0,131:0,134:0,132:0,137:1,142:0,141:0,9:16,15:0,16:0};
const PROC_TPL=[[-1,3,1000,17,0,438,3],[-1,1,0,20,0,493,3],[1,1,1000,1864,1036632,420,2],[-1,1,0,20,0,493,2],[1,3,1000,17,0,438,3],[1,1,null,19,0,292,6],[-1,1,null,19,0,292,6]];
function b64(bytes){const A='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';let s='';let i=0;for(;i+2<bytes.length;i+=3){const n=(bytes[i]<<16)|(bytes[i+1]<<8)|bytes[i+2];s+=A[(n>>18)&63]+A[(n>>12)&63]+A[(n>>6)&63]+A[n&63];}if(i<bytes.length){const n=(bytes[i]<<16)|((i+1<bytes.length?bytes[i+1]:0)<<8);s+=A[(n>>18)&63]+A[(n>>12)&63]+(i+1<bytes.length?A[(n>>6)&63]:'=')+'=';}return s;}
function b64url(bytes){return b64(bytes).replace(/\+/g,'-').replace(/\//g,'_');}
function b64dec(s){const A='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';s=s.replace(/=+$/,'');const out=[];let buf=0,bits=0;for(const ch of s){buf=(buf<<6)|A.indexOf(ch);bits+=6;if(bits>=8){bits-=8;out.push((buf>>bits)&0xff);}}return new Uint8Array(out);}
class Profile{
  constructor(seed,boot,install){this.seed=seed;this.boot=boot;this.install=install;this._c={};}
  bytes(label,size=32){const key=label+'|'+size;if(this._c[key])return this._c[key];const out=[];let ctr=0;while(out.length<size){const c=new Uint8Array(4);new DataView(c.buffer).setUint32(0,ctr);const d=hmacSha256(this.seed,concat(u8('wsgw-turing-profile-v1\0'+label),c));for(const x of d)out.push(x);ctr++;}const r=new Uint8Array(out.slice(0,size));this._c[key]=r;return r;}
  hex(label,size=16){return toHex(this.bytes(label,size));}
  integerBig(label,lo,hi){lo=BigInt(lo);hi=BigInt(hi);const v=BigInt('0x'+toHex(this.bytes(label,8)));return lo+v%(hi-lo+1n);}
  integer(label,lo,hi){return Number(this.integerBig(label,lo,hi));}
  reqInt(label,ts,lo,hi){return this.integer(`request:${ts}:${label}`,lo,hi);}
  uuid(label){const v=Array.from(this.bytes(label,16));v[6]=(v[6]&0x0f)|0x40;v[8]=(v[8]&0x3f)|0x80;const h=toHex(v);return `${h.slice(0,8)}-${h.slice(8,12)}-${h.slice(12,16)}-${h.slice(16,20)}-${h.slice(20)}`;}
  identity(){if(this._id)return this._id;const mac=Array.from(this.bytes('wifi-mac',6));mac[0]=(mac[0]&0xfe)|0x02;this._id={profile_id:this.uuid('profile-id'),android_id:this.hex('android-id',8),oaid:this.uuid('oaid'),brand:'google',model:'sdk_gphone64_arm64',release:'13',package_name:PKG,channel:CHANNEL};return this._id;}
  timing(label,ts,ref){if(ref<=0)return 0;const radius=Math.max(1,Math.floor(ref/4));const digits=String(ref).length;const lo=digits>1?10**(digits-1):0;const hi=10**digits-1;return this.reqInt(`timing:${label}`,ts,Math.max(lo,ref-radius),Math.min(hi,ref+radius));}
  javaPerf(ts){return JAVA_PERF_ORDER.map(f=>`${f}_${this.timing(String(f),ts,JAVA_PERF_REF[String(f)])}`).join(',');}
  directPerf(ts){const s=NATIVE_PERF_ORDER.map(f=>`${f}_${this.timing('native-'+f,ts,NATIVE_PERF_REF[f])}`).join(',');return `${this.javaPerf(ts)},${s}`;}
  nativeMap(cur){const id=this.identity();const boot=this.boot;const uid=this.integer('uid',10000,19999);const install=this.install;
    const ia=b64url(this.bytes('install-a',16));const ib=b64url(this.bytes('install-b',16)).replace(/=+$/,'')+'=';
    const ictx=`1:1:${uid}:${install}:${id.package_name}::${this.integer('install-slot',100000000,999999999)}:app/~~${ia}/-${ib},`;
    const pe=PROC_TPL.map((t,i)=>{const [sign,kind,ownerV,a,b,c,md]=t;const mag=this.integerBig(`process-hash-${i}`,'1000000000000000000','9000000000000000000');const ph=mag*BigInt(sign);const owner=ownerV==null?uid:ownerV;const metric=this.reqInt(`process-metric-${i}`,cur,10**(md-1),10**md-1);return `${ph}:${kind}:${owner}_${a}_${b}_${c}_${metric}`;});
    const iid=this.hex('interface-id',3);
    const net=`8,eth0;69699;3;fe80::5054:ff:fe${iid.slice(0,2)}:${iid.slice(2)};fec0::5054:ff:fe${iid.slice(0,2)}:${iid.slice(2)};10.0.2.15,dummy0;65731;1;fe80::8c95:a4ff:fe59:322`;
    const lat=this.reqInt('collection-latency',cur,8000,16000);
    const v={};for(const k of Object.keys(REF_NATIVE))v[k]=String(REF_NATIVE[k]);
    Object.assign(v,{16:id.android_id,17:ictx,26:this.hex('native-device-id',16),34:`C:1,T:${cur},LT:${lat}`,125:pe.join(','),126:String(boot),129:net,141:String(this.integer('native-property-141',1000000,9999999)),146:'1,272494655,eth0,10.0.2.15,10.0.2.3',148:id.oaid});
    return v;}
  featureMap(cur,code,nonce){const id=this.identity();const n=this.nativeMap(cur);const st=[0,1,2].map(i=>this.reqInt(`stage-${i}`,cur,1000,2200));
    return {1:id.channel,4:this.javaPerf(cur),205:n[22],210:n[34],240:n[44],250:n[100],251:n[101],252:n[102],253:n[103],254:n[104],255:n[105],256:n[106],257:n[107],258:n[113],259:n[114],264:n[24],266:n[45],267:n[17],268:n[115],269:n[116],270:n[117],271:n[46],272:n[118],273:'',279:n[120],280:n[122],281:n[126],282:n[138],284:n[146],285:n[149],286:n[150],287:n[151],288:n[152],303:`5_1_${code}_${st.join('_')}`,308:'1',309:'',402:'',406:'',2001:n[200],2005:'0',2013:JAVA_CONST['2013'],2016:JAVA_CONST['2016'],2017:JAVA_CONST['2017'],2018:String(this.integer('uid',10000,19999)),2019:n[133],2021:n[140],2029:'0',3001:String(code),3002:'1',3004:nonce,3005:'1'};}
}
function hashTags(entries,ts){const parts=entries.map(([,v])=>String(v));let st=BigInt(ts);for(let i=0;i<Math.floor((entries.length+3)/4);i++){st=((st*214013n+2531011n)>>16n)&0x7FFFn;parts.push(st.toString(16));}const d=turingHash64(u8(parts.join('')),0).toString(16);return ['01'+d,d];}
function buildM90(p,ts,nonce){const code=-22056;const id=p.identity();const f=p.featureMap(ts,code,nonce);const nm=p.nativeMap(ts);
  const nested=Object.keys(nm).map(k=>[Number(k),nm[k]]).sort((a,b)=>a[0]-b[0]);
  const [t10,t12]=hashTags(nested,ts);const uid=f[2018];const proc=`${id.package_name}:tools,${uid},untrusted_app,${uid},,init`;
  const o=new Jce();o.int64(0,ts);
  const meta=new Jce();meta.int32(0,90);meta.string(1,'90');meta.string(2,BUILD_MARKER);meta.string(3,CHANNEL);meta.int32(4,2);o.struct(1,meta.finish());
  o.mapIntStr(2,nested);
  const net=new Jce();net.string(0,'3.2.3,113');net.string(1,id.package_name);o.struct(3,net.finish());
  o.mapIntStr(5,[[3,f[303]],[8,f[308]],[9,f[309]],[7,proc],[10,t10],[12,t12],[4,p.directPerf(ts)]]);
  o.mapIntStr(6,[[2,'']]);
  const tail=new Jce();tail.string(0,'');tail.string(2,'');tail.int32(3,0);tail.string(4,'');tail.string(5,'');o.struct(8,tail.finish());
  const nb=o.finish();
  const w=new Jce();w.mapIntStr(0,[[2,id.model],[1,id.brand],[3,id.channel],[4,id.package_name]]);w.int64(1,ts);w.int32(2,1);w.struct(4,nb);w.int32(5,code);w.string(6,String(code));w.string(7,nonce);
  return {m90:w.finish(),nested:nb,tags:[t10,t12]};}
const ALNUM='0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ';
function randStr(n,alpha=ALNUM){const r=randomBytes(n*2);let s='';for(let i=0;i<n;i++)s+=alpha[((r[i*2]<<8)|r[i*2+1])%alpha.length];return s;}
function deviceToken(p,ts){const nonce=randStr(32);const {m90}=buildM90(p,ts,nonce);const key=u8(randStr(16));const comp=zlibCompressStored(concat(new Uint8Array([2]),m90));const cipher=xxteaEncrypt(comp,key);return {token:'v3:'+b64(concat(new Uint8Array([1]),rsaEncrypt(key),cipher)),time:String(ts).slice(0,10),ts};}
function appGuid(p){const a='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';return Array.from(p.bytes('app-guid',60)).map(v=>a[v%62]).join('');}

/* ===== 国网 App 接口 ===== */
const SG_BASE = 'https://csc-service.sgcc.com.cn:28630/';
const SERVER_PUB = '0409C10D38CF7B4E28097EAAA519E3157C9B4E72194CD13BD11932CE40ED5624AFEFF27F78893E4C4FC2029DA147AB6CEAE0CDC8E3A547EFCDC5AB91757FE1CA60';
const CLIENT_PRIV = '50C4AF48DF75808050729977AA6BC127DC21A404755C660B94222F9D50FA4A75';
const P_LOGIN = 'emss-uia-center-front/member/c2/f01';
const P_SMS_LOGIN = 'emss-uia-center-front/member/c2/f02';
const P_SMS = 'emss-uia-center-front/member/c1/f01';
const P_DAILY = 'emss-bia-bill-front/member/c11/f01';
const P_MONTH = 'emss-bia-bill-front/member/c51/f04';
const P_BAL = 'emss-bia-balance-front/member/c16/f01';
const CHECK_KEY = 'LNPO+ISJ+QeqNemFK+3OMUdexSn2i6pB';
const RISK_CODES = ['RK007', 'RK008'];
const FATAL_AUTH_CODES = ['-200', '-201', '4006', 'RK007', 'RK008', 'SMS_SENT', 'SMS_WAIT', 'AUTH_NEED_SMS'];

function isRiskCode(code) { return RISK_CODES.includes(String(code || '')); }
function isSmsTrigger(raw) { return /^(?:send|sms|发送|短信|重发)\d*$/i.test(clean(raw)); }
function isBusy(e) { return !!e && (/S1009|101009/.test(String(e.code || '')) || /S1009|系统(正|繁)忙/.test(String(e.message || ''))); }
class SgError extends Error { constructor(code, msg) { super(msg ? `${msg}` : code); this.code = String(code || ''); } }

function cnNow() { const d = new Date(Date.now() + 8 * 3600000); const p = (n, l = 2) => String(n).padStart(l, '0'); return { s14: `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}`, ms: p(d.getUTCMilliseconds(), 3), y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), min: d.getUTCMinutes() }; }
function reqTimestamp() { const n = cnNow(); return n.s14 + n.ms + randStr(6, '0123456789'); }
function appGuidNew() { const n = cnNow(); return randStr(40, 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') + n.s14 + n.ms + String(100 + (randomBytes(2)[0] * 256 + randomBytes(1)[0]) % 900); }

function javaHash(s) { let h = 0; for (let i = 0; i < s.length; i++) h = (Math.imul(31, h) + s.charCodeAt(i)) >>> 0; return h; }
function hashMapOrder(v) {
  if (Array.isArray(v)) return v.map(hashMapOrder);
  if (v && typeof v === 'object') {
    const buckets = {};
    Object.keys(v).forEach((k) => { let h = javaHash(k); h = (h ^ (h >>> 16)) >>> 0; const b = h & 15; (buckets[b] = buckets[b] || []).push(k); });
    const o = {};
    Object.keys(buckets).map(Number).sort((a, b) => a - b).forEach((b) => buckets[b].forEach((k) => { o[k] = hashMapOrder(v[k]); }));
    return o;
  }
  return v;
}
function loginMd5(params) { return md5hex(Object.keys(params).sort().map((k) => k + JSON.stringify(hashMapOrder(params[k]))).join('')); }

function checkCode(account) {
  let r = 0n; const rb = randomBytes(8); for (const b of rb) r = (r << 8n) | BigInt(b); r &= (1n << 63n) - 1n;
  return String(r).padStart(24, '0') + toHex(aes256EcbEncrypt(u8(`${account}${Date.now()}`), u8(CHECK_KEY)));
}
function uscInfo(dev) { return { isEncrypt: 'false', devciceIp: '127.0.0.1', devciceId: '000000', tenant: 'state_grid', member: '2202', optSys: 'Android 13', operatorType: '', devciceName: 'sdk_gphone64_arm64', pushId: '000000,000000' }; }
function loginParams(account, password, code, codeKey) {
  return {
    quInfo: { code: code || '', codeKey: codeKey || '', account, password: md5hex(password), optSys: 'Android', pushId: '000000,000000', addressCity: '', addressProvince: '', addressRegion: '' },
    uscInfo: uscInfo(),
    checkCode: checkCode(account),
    avalonValidCode: '',
  };
}
function smsLoginParams(account, code, codeKey) {
  return {
    quInfo: { account, businessType: 'login', code, optSys: 'Android', pushId: '000000,000000', codeKey },
    uscInfo: uscInfo(),
  };
}

class SgApp {
  constructor(ctx, user, pass) { this.ctx = ctx; this.user = user; this.pass = pass; this.policy = clean((ctx.env || {}).SGCC_POLICY) || 'DIRECT'; this.dev = null; this.sess = null; }
  sk(base) { return uk(base, this.user); }
  st(k, v) { try { if (v === undefined) return this.ctx.storage.getJSON(k); this.ctx.storage.setJSON(k, v); } catch (_) { return null; } return null; }
  device() {
    if (this.dev) return this.dev;
    let s = this.st(K.dev);
    if (!s || !s.seed) {
      const now = Date.now();
      const boot = now - 3600000 - Math.floor(Math.random() * (86400000 * 14 - 3600000));
      s = { seed: b64(randomBytes(32)), boot, install: boot - 86400000 - Math.floor(Math.random() * 86400000 * 179) };
    }
    const prof = new Profile(b64dec(s.seed), s.boot, s.install);
    if (!s.tok || Date.now() - s.tok.ts > 4 * 3600000) s.tok = deviceToken(prof, Date.now());
    this.st(K.dev, s);
    this.dev = { s, guid: appGuid(prof) };
    return this.dev;
  }
  headers(loginP, authed) {
    const d = this.device();
    const h = {
      'Content-Type': 'application/json; charset=UTF-8',
      timeStamp: loginP ? cnNow().s14 : reqTimestamp(),
      t: authed ? this.sess.token : '',
      userid: authed ? this.sess.userId : '0',
      AppGuid: d.guid, AppGuidNew: appGuidNew(), security: 'android', appcode: 'WSGW-SG1001-APP', datacenter: '99', AccessMethod: 'App',
      deviceTokenTX: d.s.tok.token, deviceTokenTXTime: d.s.tok.time,
      province: authed ? (this.sess.province || '') : '',
      version: '3.2.3', wsgwType: 'android', ip: '127.0.0.1', os: 'android', 'User-Agent': 'okhttp/3.14.9',
    };
    if (loginP) h.md5 = loginMd5(loginP);
    return h;
  }
  async post(path, payload, { authed = false, loginP = null } = {}) {
    const key = toHex(randomBytes(16));
    const ts = String(Date.now());
    const data = sm4EncryptHex(JSON.stringify(payload), key);
    const skey = sm2EncryptKey(key, SERVER_PUB);
    const body = JSON.stringify({ data, sign: sm3hex(skey + data + ts), skey, timestamp: ts });
    const req = { headers: this.headers(loginP, authed), body, timeout: 12000 };
    if (this.policy) req.policy = this.policy;
    let text;
    try { const r = await this.ctx.http.post(SG_BASE + path, req); text = await r.text(); if (r.status >= 500) throw new Error('HTTP ' + r.status); }
    catch (e) { throw new SgError('net', '连不上国网服务器：' + ((e && e.message) || e)); }
    let outer; try { outer = JSON.parse(text); } catch (_) { throw new SgError('net', '国网返回了无法识别的内容'); }
    if (!outer.respKey || !outer.encryptData) throw new SgError(outer.code || 'net', outer.message || '国网返回异常');
    const k2 = utf8dec(sm2DecryptKey(String(outer.respKey), CLIENT_PRIV));
    return JSON.parse(utf8dec(sm4DecryptHex(String(outer.encryptData), k2)));
  }
  static check(resp) {
    const top = String(resp.code == null ? '' : resp.code);
    const d = resp.data && typeof resp.data === 'object' ? resp.data : {};
    const srv = d.srvrt && typeof d.srvrt === 'object' ? d.srvrt : null;
    const code = srv ? String(srv.resultCode || '') : top;
    const msg = (srv && srv.resultMessage) || resp.message || '';
    if (srv && code && code !== '0000') throw new SgError(code, msg);
    if (!srv && top && top !== '1') throw new SgError(top, msg);
    return d;
  }
  saveSession(d, label) {
    const biz = d.bizrt || {};
    if (!biz.token) throw new SgError('auth', '登录没有返回凭证');
    let ui = biz.userInfo; if (Array.isArray(ui)) ui = ui.find((x) => x && typeof x === 'object') || {}; ui = ui || {};
    const life = Number(biz.tokenExpireTime) || 1296000;
    this.sess = { user: this.user, token: String(biz.token), userId: String(ui.userId || biz.userId || '0'), province: clean(ui.addressProvince), exp: Date.now() + Math.max(300, life) * 1000, accounts: (Array.isArray(ui.powerUserList) ? ui.powerUserList : []).map(acctOf).filter(Boolean) };
    this.st(this.sk(K.sess), this.sess);
    this.st(this.sk(K.loginBlock), {});
    console.log(`[SGCC] ${label}`);
    return this.sess;
  }
  async login(code, codeKey) {
    const p = loginParams(this.user, this.pass, code, codeKey);
    const resp = await this.post(P_LOGIN, p, { loginP: p });
    return this.saveSession(SgApp.check(resp), '重新登录成功');
  }
  async smsLogin(code, codeKey) {
    const p = smsLoginParams(this.user, code, codeKey);
    const resp = await this.post(P_SMS_LOGIN, p, { loginP: p });
    return this.saveSession(SgApp.check(resp), '短信验证码登录成功');
  }
  async sendSms(businessType = 'logindevice') {
    const resp = await this.post(P_SMS, { uscInfo: { tenant: 'state_grid', member: '2202', devciceId: '000000', devciceName: 'sdk_gphone64_arm64', devciceIp: '127.0.0.1' }, quInfo: { voiceCodeFlag: false, account: this.user, sendType: 0, businessType } });
    const d = SgApp.check(resp);
    const ck = d.bizrt && d.bizrt.codeKey;
    if (!ck) throw new SgError('sms', '验证码发送失败');
    return String(ck);
  }
  // 清除本地登录会话（含旧版全局会话），设备指纹保留
  dropSession() {
    this.st(this.sk(K.sess), {});
    const o = this.st(K.sess); if (o && o.user === this.user) this.st(K.sess, {});
    this.sess = null;
  }
  async ensure() {
    // 本次运行里登录已经失败过：直接复用这个错误，不再重复请求登录（之前每个接口都会各登录一次）
    if (this.loginErr) throw this.loginErr;
    let s = this.st(this.sk(K.sess));
    if (!s || !s.token) { const o = this.st(K.sess); if (o && o.user === this.user) s = o; }
    const env = this.ctx.env || {};
    const rawSms = clean(env.SGCC_SMS);
    const sms = rawSms.replace(/\D/g, '');
    const pend = this.st(this.sk(K.sms));
    const pendOk = pend && pend.user === this.user && Date.now() - pend.ts < 15 * 60000;
    const masked = `${this.user.slice(0, 3)}****${this.user.slice(-4)}`;

    // 1. 用户主动触发强制短信登录（在 SGCC_SMS 填入「发送」/「send」/「sms」/「重发」等，每个触发词仅发一次防刷短信）
    if (isSmsTrigger(rawSms)) {
      if (!pend || pend.user !== this.user || pend.trigger !== rawSms) {
        this.dropSession();
        this.st(this.sk(K.loginBlock), {});
        const codeKey = await this.sendSms('login');
        this.st(this.sk(K.sms), { user: this.user, codeKey, mode: 'login', ts: Date.now(), trigger: rawSms, used: '' });
        this.loginErr = new SgError('SMS_SENT', `短信登录验证码已发到 ${masked}，请把收到的 6 位验证码填到「短信验证码」(SGCC_SMS) 保存并刷新`);
        throw this.loginErr;
      }
      if (s && s.user === this.user && s.token && s.exp > Date.now() + 300000) { this.sess = s; return s; }
      this.loginErr = new SgError('SMS_WAIT', pendOk
        ? '短信登录验证码已发送，请把 6 位验证码替换填入「短信验证码」(SGCC_SMS) 保存并刷新（如需重发请改为「发送2」）'
        : '上次短信验证码已过期（超过 15 分钟），如需重发请将「短信验证码」(SGCC_SMS) 改为「发送2」保存并刷新');
      throw this.loginErr;
    }

    // 2. 用户提交了新的 6 位短信验证码：优先完成登录（支持官方短信登录 c2/f02 与新设备验证 c2/f01）
    if (pendOk && sms.length === 6 && sms !== pend.used) {
      this.st(this.sk(K.sms), { ...pend, used: sms });
      this.st(this.sk(K.loginBlock), {});
      try {
        return pend.mode === 'login' ? await this.smsLogin(sms, pend.codeKey) : await this.login(sms, pend.codeKey);
      } catch (e) {
        this.loginErr = e;
        throw e;
      }
    }

    // 3. 复用有效会话
    if (s && s.user === this.user && s.token && s.exp > Date.now() + 300000) { this.sess = s; return s; }

    if (!this.pass) {
      this.loginErr = new SgError('AUTH_NEED_SMS', '未填写密码，请将「短信验证码」(SGCC_SMS) 填为「发送」后刷新走短信登录');
      throw this.loginErr;
    }

    // 4. 跨运行的登录退避：国网拒绝登录（如 S1009 / RK007 / RK008）后递增等待，避免反复登录让限流/风控更久
    const blk = this.st(this.sk(K.loginBlock));
    if (blk && blk.until > Date.now()) {
      this.loginErr = isRiskCode(blk.code)
        ? new SgError('LOGIN_BACKOFF', `密码登录触发国网安全校验（${blk.code}）：可将「短信验证码」(SGCC_SMS) 改为「发送」走短信登录，或 ${updText(blk.until)} 后重试`)
        : new SgError('LOGIN_BACKOFF', `登录已失效，重新登录被国网拒绝（${blk.code || '繁忙'}），${updText(blk.until)} 后自动重试`);
      console.log(`[SGCC] 登录退避中，${updText(blk.until)} 前不再尝试登录（已连续失败 ${blk.n} 次）`);
      throw this.loginErr;
    }
    try { return await this.login(); }
    catch (e) {
      if (e.code !== '4006') {
        const n = (blk && blk.n ? blk.n : 0) + 1;
        const baseMin = isRiskCode(e.code) ? 60 : 15;
        const waitMin = Math.min(240, baseMin * 2 ** (n - 1));
        this.st(this.sk(K.loginBlock), { n, until: Date.now() + waitMin * 60000, code: String(e.code || ''), msg: String(e.message || '') });
        console.log(`[SGCC] 重新登录失败([${e.code}] ${e.message})，${waitMin} 分钟内不再尝试登录`);
        const busy = isBusy(e);
        this.loginErr = busy
          ? new SgError('LOGIN_BUSY', `登录已失效，重新登录时国网繁忙（S1009），${waitMin} 分钟后自动重试`)
          : e;
        throw this.loginErr;
      }
      if (!pendOk || Date.now() - pend.ts > 5 * 60000) {
        const codeKey = await this.sendSms('logindevice');
        this.st(this.sk(K.sms), { user: this.user, codeKey, mode: 'logindevice', ts: Date.now(), trigger: '', used: sms });
      }
      throw new SgError('4006', `国网要验证新设备：验证码已发到 ${masked}，填到「短信验证码」（SGCC_SMS）里保存，再刷新小组件`);
    }
  }
  async authed(path, payload) {
    await this.ensure();
    for (let i = 0; i < 2; i++) {
      const resp = await this.post(path, payload, { authed: true });
      try { return SgApp.check(resp); }
      catch (e) {
        console.log(`[SGCC] 接口 ${path} 响应异常(第${i + 1}次): [${e.code}] ${e.message}`);
        if (i === 0 && isBusy(e)) {
          await new Promise((r) => setTimeout(r, 1000));
          continue;
        }
        if (!['-200', '-201'].includes(e.code) || i) throw e;
        this.dropSession(); await this.ensure();
      }
    }
    return {};
  }
}

function acctOf(v) {
  if (!v || typeof v !== 'object') return null;
  const f = (...ks) => { for (const k of ks) if (v[k] != null && v[k] !== '') return String(v[k]); return ''; };
  const consNo = f('powerUserNo', 'consNo');
  if (!consNo) return null;
  const src = f('powerUserNo_dst', 'consNo_dst') || consNo;
  return { consNo, src, pro: f('proNo', 'provinceId'), org: f('orgNo'), elec: f('elecType', 'constType'), name: f('consName', 'userName', 'nickname'), orgName: f('orgName') };
}
function consType(a) { return a.elec === '04' || (a.elec === '02' && a.pro === '11102') ? '02' : '01'; }
function ymd(y, m, d) { return `${y}-${String(m).padStart(2, '0')}-${String(d).padStart(2, '0')}`; }
function monthRange(y, m) { return [ymd(y, m, 1), ymd(y, m, new Date(Date.UTC(y, m, 0)).getUTCDate())]; }

async function queryAccount(app, a, prevAcc) {
  const n = cnNow();
  const prevBill = (prevAcc && prevAcc.eleBill) || {};
  const prevDaily = (prevAcc && prevAcc.dayElecQuantity31 && Array.isArray(prevAcc.dayElecQuantity31.sevenEleList))
    ? prevAcc.dayElecQuantity31.sevenEleList
    : [];
  const prevMonthQ = (prevAcc && prevAcc.monthElecQuantity) || null;

  // 1. 优先查询电费余额接口 (c16/f01，与网上国网 App 首页同源)
  let bal = null;
  let balStale = false;
  try {
    const d = await app.authed(P_BAL, { serviceCode: '0101143', source: 'app', target: a.pro, data: { srvCode: '', serialNo: '', channelCode: '0902', funcCode: 'A1007200', acctId: app.sess.userId, userName: 'acctid01', promotType: '1', promotCode: '1', userAccountId: app.sess.userId, list: [{ consNoSrc: a.src, proCode: a.pro, sceneType: a.elec, consNo: a.consNo, orgNo: a.org }] } });
    bal = (Array.isArray(d.list) ? d.list : []).find((x) => x && typeof x === 'object') || null;
  } catch (e) {
    e.stage = e.stage || '余额';
    if (FATAL_AUTH_CODES.includes(e.code)) throw e;
    balStale = true;
    console.log(`[SGCC] 户号${a.consNo} 余额接口失败([${e.code}] ${e.message})，余额将标记为缓存数据`);
  }

  // 2. 查询日用电量明细接口 (c11/f01)；上月数据若已完整（含月末最后一天）在缓存中则直接复用，减少请求避免触发 S1009
  let daily = [];
  let monthTotal = NaN;
  let dailyStale = false;
  let lastY = n.y, lastM = n.m - 1; if (lastM < 1) { lastM += 12; lastY -= 1; }
  const lastYmKey = `${lastY}${String(lastM).padStart(2, '0')}`;
  const lastMonthEndKey = `${lastYmKey}${String(new Date(Date.UTC(lastY, lastM, 0)).getUTCDate()).padStart(2, '0')}`;
  const cachedLastMonthDays = prevDaily.filter((x) => clean(x.day).replace(/\D/g, '').startsWith(lastYmKey));
  const lastMonthComplete = cachedLastMonthDays.some((x) => clean(x.day).replace(/\D/g, '').slice(0, 8) === lastMonthEndKey);

  for (let off = 0; off < 2; off++) {
    if (off === 1 && lastMonthComplete) {
      daily = daily.concat(cachedLastMonthDays);
      continue;
    }
    let y = n.y, m = n.m - off; if (m < 1) { m += 12; y -= 1; }
    const [s, e] = monthRange(y, m);
    try {
      const d = await app.authed(P_DAILY, { serviceCode: 'BCP_000026', source: 'app', target: a.pro, data: { acctId: 'acctid01', channelCode: 'SGAPP', consNo: a.src, consNosrc: a.src, endTime: e, consType: consType(a), funcCode: 'ALIPAY_01', orgNo: a.org, proCode: a.pro, promotCode: '1', promotType: '1', serialNo: '', srvCode: '', startTime: s, userName: 'acctid01' } });
      (Array.isArray(d.sevenEleList) ? d.sevenEleList : []).forEach((x) => daily.push({ day: x.day, dayElePq: x.dayElePq, dayEleCost: x.dayEleAmt != null ? x.dayEleAmt : x.thisAmt != null ? x.thisAmt : x.dayEleCost != null ? x.dayEleCost : x.amt }));
      if (off === 0) monthTotal = num(d.totalPq);
    } catch (e) {
      e.stage = e.stage || '日用电';
      if (FATAL_AUTH_CODES.includes(e.code)) throw e;
      if (off === 0) {
        // 余额和日用电都没拿到新数据：本次刷新算失败，不更新缓存时间，界面会如实显示“更新失败，显示缓存”
        if (!bal) throw e;
        console.log(`[SGCC] 户号${a.consNo} 日用电接口失败([${e.code}] ${e.message})，余额已更新，日用电沿用缓存`);
        daily = prevDaily.slice();
        monthTotal = num(prevAcc && prevAcc.monthTotal);
        dailyStale = true;
        break;
      }
      // 上月查询失败时退回缓存里的上月数据，避免图表缺一截
      if (cachedLastMonthDays.length) daily = daily.concat(cachedLastMonthDays);
    }
  }

  // 3. 查询月度账单接口 (c51/f04)；上月账单已存在缓存且 7 天内查过则直接复用，减少请求防 S1009
  let bills = [], yearPq = NaN, yearAmt = NaN;
  const prevBills = prevMonthQ && Array.isArray(prevMonthQ.mothEleList) ? prevMonthQ.mothEleList : [];
  const prevMonthFetchedAt = num(prevMonthQ && prevMonthQ.fetchedAt);
  const prevHasLastMonth = prevBills.some((x) => clean(x && x.month).replace(/\D/g, '').slice(0, 6) === lastYmKey);
  const monthCacheFresh = prevHasLastMonth && Number.isFinite(prevMonthFetchedAt) && Date.now() - prevMonthFetchedAt < 7 * 86400000;
  let monthFetchedAt = prevMonthFetchedAt;
  if (monthCacheFresh) {
    bills = prevBills;
    yearPq = num(prevMonthQ.dataInfo && prevMonthQ.dataInfo.totalEleNum);
    yearAmt = num(prevMonthQ.dataInfo && prevMonthQ.dataInfo.totalEleCost);
  } else {
    for (const y of [n.y, n.y - 1]) {
      try {
        const d = await app.authed(P_MONTH, { serviceCode: 'BCP_000026', source: 'app', target: a.pro, data: { year: y, consNo: a.src, provinceCode: a.pro, startYm: `${y}01`, endYm: `${y}12`, funcCode: 'ALIPAY_01' } });
        const raw = Array.isArray(d.list) ? d.list : Array.isArray(d.mothEleList) ? d.mothEleList : [];
        const list = raw.map((x) => {
          const ele = Array.isArray(x.eleList) ? x.eleList : [];
          let use = num(x.monthPq != null ? x.monthPq : x.monthEleNum != null ? x.monthEleNum : x.pq);
          if (!Number.isFinite(use) && ele.length) use = ele.reduce((s, i) => s + (num(i.pq) || 0), 0);
          let cost = num(x.monthAmt != null ? x.monthAmt : x.monthEleCost != null ? x.monthEleCost : x.amt);
          if (!Number.isFinite(cost) && ele.length) cost = ele.reduce((s, i) => s + (num(i.amt) || 0), 0);
          return { month: clean(x.ym || x.month).replace(/\D/g, '').slice(0, 6), monthEleNum: use, monthEleCost: cost };
        }).filter((x) => x.month.length === 6);
        if (y === n.y) { yearPq = num(d.yearPq); yearAmt = num(d.yearAmt); if (!Number.isFinite(yearPq) && list.length) yearPq = list.reduce((s, x) => s + (x.monthEleNum || 0), 0); if (!Number.isFinite(yearAmt) && list.length) yearAmt = list.reduce((s, x) => s + (x.monthEleCost || 0), 0); }
        bills = list.concat(bills);
        monthFetchedAt = Date.now();
        if (list.length && y === n.y && n.m > 1) break;
      } catch (e) {
        e.stage = e.stage || '月账单';
        if (FATAL_AUTH_CODES.includes(e.code)) throw e;
        if (prevBills.length) {
          bills = prevBills;
          yearPq = num(prevMonthQ.dataInfo && prevMonthQ.dataInfo.totalEleNum);
          yearAmt = num(prevMonthQ.dataInfo && prevMonthQ.dataInfo.totalEleCost);
        }
        break;
      }
    }
  }

  // 转成和原兼容层一致的结构，界面层不用改
  // 余额接口拿到新数据时，余额和欠费都从零开始重新判断；只有余额接口失败时才沿用上次缓存。
  // 后付费但有预存（accountBalance/prepayBal > 0）时，sumMoney 是本期应缴账单（会被预存抵扣），按预存余额展示，避免误报欠费
  let sumMoney = bal ? NaN : num(prevBill.sumMoney);
  let owe = bal ? 0 : (num(prevBill.historyOwe) || 0);
  if (bal) {
    const sm = num(bal.sumMoney), ab = num(bal.accountBalance), pb = num(bal.prepayBal), ho = num(bal.historyOwe);
    console.log(`[SGCC] 户号${a.consNo} 余额接口原始字段: consType=${bal.consType}, sumMoney=${bal.sumMoney}, prepayBal=${bal.prepayBal}, accountBalance=${bal.accountBalance}, historyOwe=${bal.historyOwe}, date=${bal.date || bal.amtTime || ''}`);
    if (String(bal.consType) === '1') {
      sumMoney = Number.isFinite(sm) ? sm : pb;
      if (ho > 0 && !(sumMoney > 0)) owe = ho;
    } else if (ab > 0 || pb > 0) {
      sumMoney = ab > 0 ? ab : pb;
    } else if (sm > 0) {
      sumMoney = -sm;
      owe = sm;
    } else if (ho > 0) {
      sumMoney = -ho;
      owe = ho;
    } else {
      sumMoney = Number.isFinite(sm) ? 0 : NaN;
    }
  }
  // 国网返回的日期是倒序的，且月初会带上本月未来日期（用电量为“-”）；取有数值的最新一天（仅用于日志）
  const dayNum = (x) => (Number.isFinite(num(x && x.dayElePq)) ? Number(clean(x && x.day).replace(/\D/g, '').slice(0, 8)) || 0 : 0);
  const latestDay = daily.reduce((best, x) => (dayNum(x) && (!best || dayNum(x) > dayNum(best)) ? x : best), null);
  console.log(`[SGCC] 户号${a.consNo} 解析结果: 余额=${sumMoney}, 欠费=${owe > 0 || sumMoney < 0 ? '是' : '否'}, 最新日用电=${latestDay ? `${latestDay.day}:${latestDay.dayElePq}度` : '无'}, 本月累计=${monthTotal}`);
  return {
    userInfo: { consNo: a.consNo, consNo_dst: a.src, consName_dst: a.name, orgName: a.orgName, proNo: a.pro, orgNo: a.org, addrProv: clean(app.sess && app.sess.province) },
    eleBill: { sumMoney, historyOwe: owe, prepayBal: bal ? num(bal.prepayBal) : num(prevBill.prepayBal), date: bal ? clean(bal.date || bal.amtTime) : clean(prevBill.date), balTs: bal ? Date.now() : num(prevBill.balTs) },
    dayElecQuantity31: { sevenEleList: daily },
    monthElecQuantity: { mothEleList: bills, dataInfo: { totalEleNum: yearPq, totalEleCost: yearAmt }, fetchedAt: Number.isFinite(monthFetchedAt) ? monthFetchedAt : Date.now() },
    monthTotal,
    dailyStale,
    balStale,
  };
}

async function runSgcc(ctx, username, password, prevList, wantAccount = '') {
  const app = new SgApp(ctx, username, password);
  const s = await app.ensure();
  const accts = (s.accounts || []).slice(0, 6);
  if (!accts.length) return [];
  const prevArr = Array.isArray(prevList) ? prevList : [];
  // 优先查询 SGCC_ACCOUNT 指定的户号，但按原户号顺序写回以保持 #1/#2 索引稳定
  const pref = clean(wantAccount) ? accts.indexOf(pickAccount(accts, wantAccount).acc) : 0;
  const order = pref > 0 ? [pref, ...accts.map((_, i) => i).filter((i) => i !== pref)] : accts.map((_, i) => i);
  const out = new Array(accts.length);
  const startedAt = Date.now();
  let fresh = 0, lastErr = null;
  for (let step = 0; step < order.length; step++) {
    const idx = order[step];
    const a = accts[idx];
    const prevAcc = prevArr.find((x) => x && x.userInfo && (x.userInfo.consNo === a.consNo || x.userInfo.consNo_dst === a.src)) || null;
    if (step > 0 && Date.now() - startedAt > 42000) {
      console.log(`[SGCC] 耗时接近超时预算，保留户号${a.consNo}上次缓存`);
      if (prevAcc) out[idx] = { ...prevAcc, balStale: true, dailyStale: true };
      continue;
    }
    if (step > 0) await new Promise((r) => setTimeout(r, 300));
    try { out[idx] = await queryAccount(app, a, prevAcc); fresh++; }
    catch (e) {
      lastErr = e;
      if (['4006', 'RK007', 'RK008', 'SMS_SENT', 'SMS_WAIT', 'AUTH_NEED_SMS'].includes(e.code)) throw e; // 需要用户操作，直接上报
      console.log(`[SGCC] 户号${a.consNo} 本次查询失败([${e.code}] ${e.message})${prevAcc ? '，保留上次缓存' : ''}`);
      // 之前这里会直接丢掉失败的户号（日志显示“共 1 个户号”），现在保留上次缓存并标记为旧数据
      if (prevAcc) out[idx] = { ...prevAcc, balStale: true, dailyStale: true };
    }
  }
  // 没有任何户号拿到新数据：本次刷新算失败（不更新缓存时间）
  if (!fresh) throw lastErr || new Error('户号数据查询失败');
  return out.filter(Boolean);
}

/* ==================== 解析 ==================== */

// SGCC_ACCOUNT：户号全号或后几位（脱敏户号也能按尾号匹配），也可填 #2 表示第 2 个户号；多个用逗号分隔时取第一个能匹配的
function matchAcc(x, w) {
  const u = (x && x.userInfo) || x || {};
  const d = w.replace(/\D/g, '');
  if (!d) return false;
  return [u.consNo, u.consNo_dst, u.consNoSrc, u.src].some((v) => {
    const c = clean(v);
    if (!c) return false;
    if (c.replace(/\D/g, '').endsWith(d) || c.endsWith(w)) return true;
    const tail = (c.match(/(\d+)$/) || [])[1] || '';
    return tail.length >= 3 && d.endsWith(tail) && d.length >= tail.length;
  });
}
function pickAccount(list, want) {
  if (!Array.isArray(list) || !list.length) return { acc: null };
  const ws = clean(want).split(/[,，;；\s]+/).filter(Boolean);
  for (const w of ws) {
    const idx = w.match(/^#(\d)$/);
    if (idx) { const a = list[Number(idx[1]) - 1]; if (a) return { acc: a }; continue; }
    const hit = list.find((x) => matchAcc(x, w));
    if (hit) return { acc: hit };
  }
  return { acc: list[0], miss: ws.length ? ws.join(',') : '' };
}

function dayKey(s) {
  const d = clean(s).replace(/\D/g, '');
  return d.length >= 8 ? d.slice(0, 8) : '';
}

function cnYmdKey(off = 0) {
  const d = new Date(Date.now() + 8 * 3600000 + off * 86400000);
  return `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, '0')}${String(d.getUTCDate()).padStart(2, '0')}`;
}
function latestKey(list) {
  let m = '';
  (list || []).forEach((a) => {
    const l = a && a.dayElecQuantity31 && a.dayElecQuantity31.sevenEleList;
    (Array.isArray(l) ? l : []).forEach((x) => {
      if (!Number.isFinite(num(x && x.dayElePq))) return;
      const k = dayKey(x.day);
      if (k && k > m) m = k;
    });
  });
  return m;
}
// 最新一天是昨天才叫「昨日」，否则叫「最新」，避免国网月初出账或跑批延迟时把几天前的数据误标为昨日
function dayWord(key) { return !key ? '昨日' : key === cnYmdKey(-1) ? '昨日' : key === cnYmdKey(0) ? '今日' : '最新'; }

// 全国 31 省居民阶梯电价与分界内置离线表（核对截至 2026-11-11，源自 95598 与各省发改委，详见同目录 provinces.json）
// c: 国标行政区划前两位（与国网 proNo / orgNo 前两位一致）；cy: annual=年阶梯 / monthly=月阶梯 / bimonthly=双月阶梯
const REGIONS = [
  { c: '11', s: '北京', cy: 'monthly', t: [240, 400], p: [0.4883, 0.5383, 0.7883] },
  { c: '12', s: '天津', cy: 'annual', t: [2640, 4800], p: [0.49, 0.54, 0.79] },
  { c: '13', s: '河北', cy: 'annual', t: [2160, 3360], p: [0.52, 0.57, 0.82] },
  { c: '14', s: '山西', cy: 'bimonthly', t: [340, 520], p: [0.477, 0.527, 0.777] },
  { c: '15', s: '内蒙古', cy: 'annual', t: [2040, 3120], p: [0.415, 0.465, 0.715] },
  { c: '21', s: '辽宁', cy: 'annual', t: [2640, 3720], p: [0.5, 0.55, 0.8] },
  { c: '22', s: '吉林', cy: 'annual', t: [2040, 3120], p: [0.525, 0.575, 0.825] },
  { c: '23', s: '黑龙江', cy: 'annual', t: [2040, 3120], p: [0.51, 0.56, 0.81] },
  { c: '31', s: '上海', cy: 'annual', t: [3120, 4800], p: [0.617, 0.667, 0.917] },
  { c: '32', s: '江苏', cy: 'annual', t: [2760, 4800], p: [0.5283, 0.5783, 0.8283] },
  { c: '33', s: '浙江', cy: 'annual', t: [2760, 4800], p: [0.538, 0.588, 0.838] },
  { c: '34', s: '安徽', cy: 'annual', t: [2160, 4200], p: [0.5653, 0.6153, 0.8653] },
  { c: '35', s: '福建', cy: 'monthly', t: [230, 420], p: [0.4983, 0.5483, 0.7983] },
  { c: '36', s: '江西', cy: 'annual', t: [2160, 4200], p: [0.6, 0.65, 0.9] },
  { c: '37', s: '山东', cy: 'annual', t: [2520, 4800], p: [0.5469, 0.5969, 0.8469] },
  { c: '41', s: '河南', cy: 'annual', t: [2160, 3120], p: [0.56, 0.61, 0.86] },
  { c: '42', s: '湖北', cy: 'annual', t: [2160, 4800], p: [0.558, 0.608, 0.858] },
  { c: '43', s: '湖南', cy: 'monthly', t: [200, 350], p: [0.588, 0.638, 0.888] },
  { c: '44', s: '广东', cy: 'monthly', t: [260, 600], p: [0.589, 0.639, 0.889] },
  { c: '45', s: '广西', cy: 'annual', t: [2040, 3240], p: [0.5283, 0.5783, 0.8283] },
  { c: '46', s: '海南', cy: 'monthly', t: [220, 360], p: [0.6083, 0.6583, 0.9083] },
  { c: '50', s: '重庆', cy: 'annual', t: [2400, 4800], p: [0.52, 0.57, 0.82] },
  { c: '51', s: '四川', cy: 'monthly', t: [180, 280], p: [0.5224, 0.6224, 0.8224] },
  { c: '52', s: '贵州', cy: 'annual', t: [3000, 4700], p: [0.4556, 0.5056, 0.7556] },
  { c: '53', s: '云南', cy: 'annual', t: [1560, 3600], p: [0.36, 0.45, 0.5] },
  { c: '54', s: '西藏', cy: 'monthly', t: [300, 400], p: [0.49, 0.539, 0.588] },
  { c: '61', s: '陕西', cy: 'annual', t: [2160, 4200], p: [0.4983, 0.5483, 0.7983] },
  { c: '62', s: '甘肃', cy: 'monthly', t: [160, 240], p: [0.51, 0.56, 0.81] },
  { c: '63', s: '青海', cy: 'monthly', t: [150, 230], p: [0.3771, 0.4271, 0.6771] },
  { c: '64', s: '宁夏', cy: 'monthly', t: [170, 260], p: [0.4486, 0.4986, 0.7486] },
  { c: '65', s: '新疆', cy: 'annual', t: [], p: [0.39] },
];

function resolveRegion(u, envObj, month) {
  const want = clean(envObj.SGCC_REGION);
  let row = null;
  if (want && want !== '自动' && want.toLowerCase() !== 'auto') {
    const w = want.replace(/(?:省|市|壮族自治区|回族自治区|维吾尔自治区|自治区)$/, '');
    row = REGIONS.find((r) => r.s === want || r.s === w) || null;
  }
  if (!row) {
    for (const raw of [u.proNo, u.orgNo, u.addrProv]) {
      const code2 = clean(raw).replace(/\D/g, '').slice(0, 2);
      if (code2.length === 2) {
        row = REGIONS.find((r) => r.c === code2) || null;
        if (row) break;
      }
    }
  }
  if (!row) {
    const hint = `${clean(u.orgName)} ${clean(u.addrProv)}`.trim();
    if (hint) row = REGIONS.find((r) => hint.includes(r.s)) || null;
  }
  if (!row) row = REGIONS[0];
  let tiers = row.t.slice(), prices = row.p.slice();
  if (row.s === '湖南' && [1, 2, 6, 7, 8, 12].includes(month)) tiers = [200, 450];
  else if (row.s === '广东') tiers = month >= 5 && month <= 10 ? [260, 600] : [200, 400];
  else if (row.s === '海南') tiers = month >= 4 && month <= 10 ? [220, 360] : [160, 290];
  else if (row.s === '四川') tiers = month >= 7 && month <= 9 ? [260, 460] : [180, 280];
  else if (row.s === '西藏' && month >= 5 && month <= 10) { tiers = [100, 200]; prices = [0.49, 0.4165, 0.343]; }
  return { short: row.s, cycle: row.cy, tiers, prices };
}

function parse(acc) {
  const u = acc.userInfo || {};
  const bill = acc.eleBill || {};
  const dq = acc.dayElecQuantity31 || acc.dayElecQuantity || {};
  const mq = acc.monthElecQuantity || {};
  const days = (Array.isArray(dq.sevenEleList) ? dq.sevenEleList : [])
    .map((x) => ({ key: dayKey(x.day), v: num(x.dayElePq), cost: num(x.dayEleCost) }))
    .filter((x) => x.key && Number.isFinite(x.v) && x.v >= 0)
    .sort((a, b) => (a.key < b.key ? -1 : 1));
  const uniq = [];
  days.forEach((x) => { if (!uniq.length || uniq[uniq.length - 1].key !== x.key) uniq.push(x); });
  const cn = cnNow();
  const ym = `${cn.y}${String(cn.m).padStart(2, '0')}`;
  const monthDays = uniq.filter((x) => x.key.startsWith(ym));
  const months = (Array.isArray(mq.mothEleList) ? mq.mothEleList : Array.isArray(mq.monthEleList) ? mq.monthEleList : [])
    .map((x) => ({ key: clean(x.month).replace(/\D/g, '').slice(0, 6), v: num(x.monthEleNum), cost: num(x.monthEleCost) }))
    .filter((x) => x.key && Number.isFinite(x.v))
    .sort((a, b) => (a.key < b.key ? -1 : 1));
  const lastMonth = months.filter((x) => x.key < ym).pop() || null;
  const sum = num(bill.sumMoney);
  const owe = num(bill.historyOwe) > 0 || sum < 0;
  const last = uniq[uniq.length - 1] || null;
  const info = mq.dataInfo || {};

  // 阶梯电价：默认按户号归属省（proNo）或用户所选 SGCC_REGION 自动匹配年/月/双月阶梯与单价，也支持手动填 SGCC_TIERS / SGCC_PRICE 覆盖
  const envObj = globalThis.__sgEnv || {};
  const reg = resolveRegion(u, envObj, cn.m);
  const tierEnv = clean(envObj.SGCC_TIERS);
  const tiers = tierEnv ? tierEnv.split(/[,，\s]+/).map(Number).filter((x) => Number.isFinite(x) && x > 0).sort((a, b) => a - b) : reg.tiers;
  const cycle = tierEnv && tiers.length ? (tiers[0] >= 1000 ? 'annual' : reg.cycle) : reg.cycle;
  const priceTable = reg.prices;
  const monthUseVal = Number.isFinite(num(acc.monthTotal)) ? num(acc.monthTotal) : monthDays.length ? monthDays.reduce((a, b) => a + b.v, 0) : NaN;
  const yearKey = String(cn.y);
  const settled = months.filter((x) => x.key.startsWith(yearKey));
  const lastSet = settled.length ? settled[settled.length - 1].key : '';
  const settledUse = settled.reduce((a, b) => a + b.v, 0);
  let yearTotal = settledUse;
  if (!settled.length && Number.isFinite(num(info.totalEleNum))) yearTotal = num(info.totalEleNum);
  uniq.forEach((x) => { const m6 = x.key.slice(0, 6); if (x.key.startsWith(yearKey) && m6 > lastSet && m6 < ym) yearTotal += x.v; });
  if (ym.startsWith(yearKey) && ym > lastSet && Number.isFinite(monthUseVal)) yearTotal += monthUseVal;

  const hasUsageData = uniq.length > 0 || months.length > 0 || Number.isFinite(monthUseVal) || yearTotal > 0;
  let tier = null;
  if (tiers.length >= 2 && hasUsageData) {
    const mBasis = Number.isFinite(monthUseVal) ? monthUseVal : 0;
    let bimonthlyBasis = mBasis;
    if (cycle === 'bimonthly' && cn.m % 2 === 0) {
      const prevYm = `${cn.y}${String(cn.m - 1).padStart(2, '0')}`;
      const prevM = months.find((x) => x.key === prevYm);
      const prevDaySum = uniq.filter((x) => x.key.startsWith(prevYm)).reduce((a, b) => a + b.v, 0);
      bimonthlyBasis = mBasis + (prevM && Number.isFinite(prevM.v) ? prevM.v : prevDaySum);
    }
    const basis = cycle === 'monthly'
      ? mBasis
      : cycle === 'bimonthly'
        ? bimonthlyBasis
        : yearTotal;
    if (Number.isFinite(basis) && (basis > 0 || cycle !== 'annual')) {
      const lv = basis <= tiers[0] ? 1 : basis <= tiers[1] ? 2 : 3;
      tier = {
        lv,
        total: basis,
        cycle,
        region: reg.short,
        left: lv < 3 ? tiers[lv - 1] - basis : 0,
        price: priceTable.length >= lv ? priceTable[lv - 1] : NaN,
      };
    }
  }
  const flatPrice = !tier && !tiers.length && priceTable.length === 1 ? priceTable[0] : NaN;
  const customPrice = num(envObj.SGCC_PRICE);
  const hasCustomPrice = Number.isFinite(customPrice) && customPrice > 0;
  const priced = months.filter((x) => x.v > 0 && x.cost > 0).pop();
  const unitPrice = hasCustomPrice
    ? customPrice
    : (tier && Number.isFinite(tier.price)
      ? tier.price
      : Number.isFinite(flatPrice)
        ? flatPrice
        : priced
          ? priced.cost / priced.v
          : (priceTable[0] || 0.4883));
  const yearUseVal = yearTotal > 0 ? yearTotal : num(info.totalEleNum);
  const settledCost = Number.isFinite(num(info.totalEleCost))
    ? num(info.totalEleCost)
    : (settled.some((x) => Number.isFinite(x.cost))
      ? settled.reduce((a, b) => a + (Number.isFinite(b.cost) ? b.cost : 0), 0)
      : NaN);
  const unsettledUse = Math.max(0, yearTotal - settledUse);
  const yearCostVal = Number.isFinite(settledCost)
    ? settledCost + unsettledUse * unitPrice
    : (yearTotal > 0 ? yearTotal * unitPrice : NaN);
  // 预计可用天数：余额 ÷（近 7 天日均电量 × 单价）
  let estDays = num(bill.dayNum);
  if (!Number.isFinite(estDays) && !owe && Number.isFinite(sum) && sum > 0) {
    const recent = uniq.slice(-7);
    const avg = recent.length ? recent.reduce((a, b) => a + b.v, 0) / recent.length : NaN;
    if (avg > 0) estDays = Math.floor(sum / (avg * unitPrice));
  }
  const yesterdayCostVal = last && Number.isFinite(last.cost) && last.cost > 0
    ? last.cost
    : (last && Number.isFinite(last.v) ? last.v * unitPrice : NaN);
  return {
    name: (() => { const n = clean(u.consName_dst || u.consName); return /[:：]/.test(n) || n.length > 12 ? '' : n; })(),
    consNo: clean(u.consNo_dst || u.consNo),
    org: clean(u.orgName),
    region: reg.short,
    balance: Number.isFinite(sum) ? Math.abs(sum) : NaN,
    owe,
    prepay: num(bill.prepayBal),
    days: estDays,
    billDate: clean(bill.date),
    yesterday: last ? last.v : NaN,
    yesterdayCost: yesterdayCostVal,
    yesterdayKey: last ? last.key : '',
    monthUse: monthUseVal,
    monthCost: Number.isFinite(monthUseVal) ? monthUseVal * unitPrice : NaN,
    unitPrice,
    customPrice: hasCustomPrice,
    flatPrice,
    lastMonth,
    yearUse: yearUseVal,
    yearCost: yearCostVal,
    tier,
    daily: uniq.slice(-30),
    months: months.slice(-24),
    dailyStale: Boolean(acc.dailyStale),
    balStale: Boolean(acc.balStale),
    balTs: num(bill.balTs),
  };
}


function friendly(e) {
  const code = (e && e.code) || '';
  const msg = clean((e && e.message) || e).replace(/^Error:\s*/, '');
  if (['LOGIN_BACKOFF', 'LOGIN_BUSY', 'SMS_SENT', 'SMS_WAIT', 'AUTH_NEED_SMS'].includes(code)) return msg;
  if (isRiskCode(code)) return `国网触发安全校验（${code}）：可将「短信验证码」(SGCC_SMS) 改为「发送」后刷新走短信登录，或先在官方 App 登录`;
  if (code === '0100' || /密码错误/.test(msg)) return '账号或密码错误（连错 5 次会锁 30 分钟），请检查模块里的账号密码';
  if (isBusy(e)) return `国网服务器繁忙（S1009${e && e.stage ? '，卡在' + e.stage : ''}），稍后会自动重试`;
  return msg || '查询失败';
}

async function getData(ctx, force) {
  const env = (ctx && ctx.env) || globalThis.__sgEnv || {};
  const username = clean(env.SGCC_USERNAME);
  const password = clean(env.SGCC_PASSWORD);
  const rawSms = clean(env.SGCC_SMS);
  let cache = null;
  if (!username || (!password && !rawSms)) {
    console.log('[SGCC] 未检测到账号或密码配置');
    return { configured: false, cache: null };
  }
  const KD = uk(K.data, username), KE = uk(K.err, username), KL = uk(K.lock, username);
  try { cache = ctx.storage.getJSON(KD); } catch (_) {}
  if (!cache) { try { const o = ctx.storage.getJSON(K.data); if (o && o.user === username) cache = o; } catch (_) {} }
  const mine = cache && cache.user === username && cache.v === 3 ? cache : null;
  let err = null;
  try { err = ctx.storage.getJSON(KE); } catch (_) {}
  const sig = md5hex(username + '|' + password + '|' + rawSms);

  // 检测用户是否在 SGCC_SMS 发起了新的短信发送触发词，或填入了新的 6 位短信验证码：若是则跳过缓存与退避立即执行
  let pend = null;
  try { pend = ctx.storage.getJSON(uk(K.sms, username)); } catch (_) {}
  const pendOk = pend && pend.user === username && Date.now() - pend.ts < 15 * 60000;
  const smsDigits = rawSms.replace(/\D/g, '');
  const hasPendingSmsAction = (isSmsTrigger(rawSms) && (!pend || pend.user !== username || pend.trigger !== rawSms))
    || (pendOk && smsDigits.length === 6 && smsDigits !== pend.used);
  if (hasPendingSmsAction) force = true;

  // 国网每天早间（约 06:00~08:30）跑批结算前一日电费：
  // 若缓存是今天北京时间 08:30 之前拉取的（如早上 06:19），且当前已满 08:30，则自动视为结算前旧缓存，触发一次刷新；
  // 若已过 09:00 但国网最新日用电还没更新到昨天，则将缓存有效期缩短为最多 2 小时以便白天及时追更
  const nowCn = cnNow();
  const today0830 = Date.UTC(nowCn.y, nowCn.m - 1, nowCn.d, 0, 30, 0);
  const isPreSettlementCache = mine && mine.ts && Date.now() >= today0830 && mine.ts < today0830;

  const hours = Math.max(1, num(env.SGCC_REFRESH) || 6);
  let ttl = hours * 3600000;
  if (mine && mine.list && nowCn.h >= 9 && latestKey(mine.list) < cnYmdKey(-1)) ttl = Math.min(ttl, 2 * 3600000);
  if (mine && mine.list && Date.now() - mine.ts < ttl && !force && !isPreSettlementCache) {
    const recentErr = err && err.sig === sig && err.ts > mine.ts ? err.msg : '';
    console.log(`[SGCC] 命中本地缓存(更新于 ${updText(mine.ts)}，有效间隔 ${ttl / 3600000}h)${recentErr ? ' | 上次刷新异常: ' + recentErr : ''}`);
    return { configured: true, cache: mine, error: recentErr };
  }
  if (isPreSettlementCache && !force) {
    console.log(`[SGCC] 检测到缓存(${updText(mine.ts)})早于今日 08:30 国网日结时间，自动触发刷新`);
  }

  // 失败退避：密码错误/设备验证类错误退避 30 分钟（避免锁号）；网络波动等临时错误在同版本非强制刷新时退避 2 分钟
  if (!hasPendingSmsAction && err && err.sig === sig && err.msg) {
    const isAuthLockErr = ['0100', '4006'].includes(String(err.code || '')) || /密码错误|验证新设备/.test(err.msg);
    const backoffMs = isAuthLockErr ? 30 * 60000 : (force || err.ver !== SG_VER ? 0 : 2 * 60000);
    if (backoffMs > 0 && Date.now() - err.ts < backoffMs) {
      console.log(`[SGCC] 失败退避中(剩余 ${Math.ceil((backoffMs - (Date.now() - err.ts)) / 1000)}s): ${err.msg}`);
      return { configured: true, cache: mine, error: err.msg };
    }
  }
  let lock = 0;
  try { lock = Number(ctx.storage.get(KL) || 0); } catch (_) {}
  if (lock && Date.now() - lock < 60000) {
    if (force) {
      for (let w = 0; w < 5; w++) {
        await new Promise((r) => setTimeout(r, 1000));
        try { lock = Number(ctx.storage.get(KL) || 0); } catch (_) { lock = 0; }
        let latest = null;
        try { latest = ctx.storage.getJSON(KD); } catch (_) {}
        if (latest && latest.user === username && latest.v === 3 && latest.ts > (mine ? mine.ts : 0)) {
          console.log('[SGCC] 等待并发请求完成后命中最新缓存');
          return { configured: true, cache: latest };
        }
        if (!lock || Date.now() - lock >= 60000) break;
      }
    }
    if (lock && Date.now() - lock < 60000) {
      console.log('[SGCC] 已有并发请求正在执行，跳过本次重复请求');
      return { configured: true, cache: mine, busy: true, error: mine ? '' : '正在登录网上国网…' };
    }
  }
  try { ctx.storage.set(KL, String(Date.now())); } catch (_) {}
  try {
    console.log(`[SGCC] 开始向网上国网拉取最新数据(force=${Boolean(force)})...`);
    const list = await runSgcc(ctx, username, password, mine ? mine.list : [], env.SGCC_ACCOUNT);
    const next = { v: 3, ts: Date.now(), user: username, list };
    try { ctx.storage.setJSON(KD, next); ctx.storage.setJSON(KE, {}); } catch (_) {}
    console.log(`[SGCC] 国网数据拉取成功，已更新缓存(${updText(next.ts)})，共 ${list.length} 个户号`);
    return { configured: true, cache: next };
  } catch (e) {
    const msg = friendly(e);
    const code = String((e && e.code) || '');
    console.log(`[SGCC] 国网数据拉取失败: [${code}] ${msg}`);
    const rec = { sig, ts: Date.now(), msg, code, ver: SG_VER };
    // S1009 持续超过 30 分钟：大概率是登录会话被国网限流，清除会话（保留设备指纹，避免触发陌生设备验证），
    // 下次刷新时重新登录。做法参考 githubdulong/Script 的 SGCC.js「清除缓存」；每 6 小时最多重置一次
    if (isBusy(e)) {
      const prevBusy = err && err.sig === sig && err.s1009Since;
      rec.s1009Since = prevBusy ? err.s1009Since : Date.now();
      rec.resetAt = (err && err.sig === sig && err.resetAt) || 0;
      if (Date.now() - rec.s1009Since > 30 * 60000 && Date.now() - rec.resetAt > 6 * 3600000) {
        try { ctx.storage.setJSON(uk(K.sess, username), {}); } catch (_) {}
        try { const o = ctx.storage.getJSON(K.sess); if (o && o.user === username) ctx.storage.setJSON(K.sess, {}); } catch (_) {}
        rec.resetAt = Date.now();
        console.log('[SGCC] S1009 已持续超过 30 分钟，已清除登录会话（保留设备指纹），下次刷新将重新登录');
      }
    }
    try { ctx.storage.setJSON(KE, rec); } catch (_) {}
    return { configured: true, cache: mine, error: msg };
  } finally {
    try { ctx.storage.set(KL, '0'); } catch (_) {}
  }
}

/* ==================== 界面 ==================== */

const C = {
  text: { light: '#000000', dark: '#FFFFFF' },
  dim: { light: '#3C3C4399', dark: '#EBEBF599' },
  faint: { light: '#3C3C4366', dark: '#EBEBF566' },
  glass: { light: '#FFFFFFA6', dark: '#FFFFFF14' },
  brand: '#00A3A0',
  bolt: '#FFD60A',
  blue: '#0A84FF',
  teal: '#64D2FF',
  ok: '#30D158',
  warn: '#FF9F0A',
  fail: '#FF453A',
};

function bg() {
  return {
    type: 'linear',
    colors: [{ light: '#E6FAF6', dark: '#04201E' }, { light: '#EAF3FF', dark: '#0A1630' }, { light: '#F1F6EC', dark: '#07120D' }],
    stops: [0, 0.55, 1],
    startPoint: { x: 0, y: 0 },
    endPoint: { x: 1, y: 1 },
  };
}
function T(value, size, color, weight = 'regular', extra = {}) {
  return { type: 'text', text: String(value), font: { size, weight }, textColor: color || C.text, maxLines: 1, minScale: 0.6, ...extra };
}
function icon(name, color, size = 12) { return { type: 'image', src: `sf-symbol:${name}`, width: size, height: size, color }; }
function row(children, extra = {}) { return { type: 'stack', direction: 'row', alignItems: 'center', gap: 5, children, ...extra }; }
function col(children, extra = {}) { return { type: 'stack', direction: 'column', alignItems: 'start', gap: 2, children, ...extra }; }
function glass(children, extra = {}) { return { type: 'stack', direction: 'column', alignItems: 'start', gap: 4, padding: 10, borderRadius: 16, backgroundColor: C.glass, children, ...extra }; }
const spacer = () => ({ type: 'spacer' });

function fmt(v, d = 1) {
  if (!Number.isFinite(v)) return '--';
  if (Math.abs(v) >= 1000) return v.toFixed(0);
  return v.toFixed(v % 1 === 0 && d === 1 ? 0 : d);
}
function money(v) { return Number.isFinite(v) ? v.toFixed(2) : '--'; }
function mmdd(key) { return key && key.length >= 8 ? `${Number(key.slice(4, 6))}/${Number(key.slice(6, 8))}` : ''; }
function cnParts(ts) {
  const d = new Date(ts + 8 * 3600000);
  return { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate(), h: d.getUTCHours(), min: d.getUTCMinutes() };
}
function hhmmOf(ts) { const p = cnParts(ts); return `${String(p.h).padStart(2, '0')}:${String(p.min).padStart(2, '0')}`; }
function updText(ts) {
  if (!ts) return '';
  const d = cnParts(ts), n = cnParts(Date.now());
  return d.y === n.y && d.m === n.m && d.d === n.d ? hhmmOf(ts) : `${d.m}/${d.d} ${hhmmOf(ts)}`;
}

function balColor(p) {
  if (p.owe) return C.fail;
  if (Number.isFinite(p.days) && p.days <= 7) return C.warn;
  const limit = lowLimitOf(globalThis.__sgEnv || {});
  if (limit > 0 && Number.isFinite(p.balance) && p.balance < limit) return C.warn;
  return C.ok;
}

// 用 stack 拼柱状图：每天一列 flex:1，自动铺满任何宽度，日期标签和柱子天然对齐
function hexA(hex, a) { return hex + Math.round(Math.max(0, Math.min(1, a)) * 255).toString(16).padStart(2, '0').toUpperCase(); }
function flexBars(vals, H, opts = {}) {
  const n = vals.length;
  if (!n) return row([spacer()], { height: H });
  const max = Math.max(...vals, 0.1);
  const top = opts.top || '#64D2FF', bottom = opts.bottom || '#00A3A0';
  const hotC = opts.hot || '#FF9F0A', latestC = opts.latest || '#30D158';
  const labels = opts.labels || null;
  const ls = opts.size || 7;
  const gap = n > 20 ? 2 : n > 10 ? 3 : 5;
  const cols = vals.map((v, i) => {
    const bh = Math.max(2, Math.round((v / max) * H));
    const hot = v === max && v > 0;
    const latest = i === n - 1;
    const fade = 0.55 + 0.45 * (i / Math.max(1, n - 1));
    const bar = { type: 'stack', direction: 'row', height: bh, borderRadius: Math.min(4, bh / 2), children: [spacer()] };
    if (latest) bar.backgroundColor = latestC;
    else if (hot) bar.backgroundColor = hotC;
    else bar.backgroundGradient = { type: 'linear', colors: [hexA(top, fade), hexA(bottom, fade)], startPoint: { x: 0, y: 0 }, endPoint: { x: 0, y: 1 } };
    // 列内不用 gap（之前 spacer/柱子/标签之间各有 2pt 隐形间距，实际高度会超出声明高度）；柱子与标签之间固定 2pt
    const kids = [spacer(), bar];
    if (labels) {
      let color = opts.weekend && opts.weekend[i] ? '#64D2FF99' : C.faint, weight = 'regular';
      if (hot) { color = hotC; weight = 'semibold'; }
      if (opts.strong && opts.strong[i]) { color = C.dim; weight = 'semibold'; }
      if (latest) { color = latestC; weight = 'bold'; }
      kids.push({ type: 'spacer', length: 2 }, T(labels[i], ls, color, weight, { minScale: 0.4 }));
    }
    // 标签文字行高约为字号的 1.3 倍
    return { type: 'stack', direction: 'column', alignItems: 'center', flex: 1, gap: 0, height: H + (labels ? 2 + Math.ceil(ls * 1.3) : 0), children: kids };
  });
  return row(cols, { gap, alignItems: 'end' });
}

function dayLabels(list) {
  return {
    labels: list.map((x) => String(Number(x.key.slice(6, 8)))),
    weekend: list.map((x) => { const d = new Date(Date.UTC(Number(x.key.slice(0, 4)), Number(x.key.slice(4, 6)) - 1, Number(x.key.slice(6, 8)))).getUTCDay(); return d === 0 || d === 6; }),
    strong: list.map((x) => x.key.slice(6, 8) === '01'),
  };
}
function rangeText(list) { return list.length ? `${mmdd(list[0].key)}–${mmdd(list[list.length - 1].key)}` : ''; }

function dot(color) { return { type: 'stack', width: 6, height: 6, borderRadius: 3, backgroundColor: color, children: [] }; }
function legend(peakText) {
  return row([dot('#30D158'), T('最新', 8, C.faint), dot('#FF9F0A'), T(peakText, 8, C.faint)], { gap: 3 });
}

const TIER_CN = ['', '一阶', '二阶', '三阶'];
function fmtPrice(v) { return Number.isFinite(v) ? String(Number(v.toFixed(4))) : ''; }

function header(p, ts, compact) {
  const tail = p.consNo ? `尾号${p.consNo.replace(/\D/g, '').slice(-4) || p.consNo.slice(-4)}` : '';
  const priceTag = !compact
    ? (p.customPrice
      ? `${p.tier ? TIER_CN[p.tier.lv] + '·' : ''}¥${fmtPrice(p.unitPrice)}/度`
      : p.tier && Number.isFinite(p.tier.price)
        ? `${TIER_CN[p.tier.lv]}·¥${fmtPrice(p.tier.price)}/度`
        : Number.isFinite(p.flatPrice)
          ? `¥${fmtPrice(p.flatPrice)}/度`
          : '')
    : '';
  return row([
    { type: 'stack', width: 20, height: 20, borderRadius: 6, backgroundColor: { light: '#00A3A01F', dark: '#00A3A033' }, alignItems: 'center', justifyContent: 'center', children: [icon('bolt.fill', C.brand, 11)] },
    T(compact ? '国家电网' : '网上国网', 12, C.text, 'bold'),
    ...(!compact && (p.name || tail) ? [T(p.name || tail, 10, C.dim, 'medium')] : []),
    ...(!compact && p.count > 1 ? [T(`${p.index}/${p.count}`, 9, C.faint)] : []),
    ...(!compact && p.login ? [T(`账号${p.login}`, 9, C.faint)] : []),
    ...(!compact && p.miss ? [T(`没找到户号 ${p.miss}`, 9, C.warn, 'medium')] : []),
    spacer(),
    ...(priceTag ? [T(priceTag, 9, C.dim, 'medium')] : []),
    icon('arrow.clockwise', C.faint, 9),
    T(updText(ts), 10, C.dim),
  ], { gap: 4, height: 20 });
}

function tierText(p, short) {
  const t = p.tier;
  if (!t) return '';
  const cyWord = t.cycle === 'monthly' ? '本月' : t.cycle === 'bimonthly' ? '本双月' : '年累计';
  if (t.lv >= 3) return short ? '三阶' : `三阶 · ${cyWord} ${fmt(t.total, 0)} 度`;
  return short ? TIER_CN[t.lv] : `${TIER_CN[t.lv]} · 距${TIER_CN[t.lv + 1]} ${fmt(Math.max(0, t.left), 0)} 度`;
}
function tierColor(p) { return !p.tier ? C.faint : p.tier.lv === 1 ? C.ok : p.tier.lv === 2 ? C.warn : C.fail; }

function statCell(sym, tint, label, value, unit, sub, subColor, h = 58) {
  return glass([
    row([icon(sym, tint, 10), T(label, 10, C.dim, 'medium')], { gap: 3 }),
    row([T(value, 17, C.text, 'bold'), T(unit, 9, C.dim, 'medium')], { alignItems: 'end', gap: 2 }),
    T(sub || ' ', 8, subColor || C.faint),
  ], { flex: 1, height: h, justifyContent: 'center', gap: 2, padding: [6, 8], borderRadius: 13 });
}

function balanceBlock(p, big = 24) {
  const c = balColor(p);
  return col([
    row([icon(p.owe ? 'exclamationmark.triangle.fill' : 'yensign.circle.fill', c, 10), T(p.owe ? '欠费' : '账户余额', 10, C.dim, 'medium')], { gap: 3 }),
    row([T('¥', 12, c, 'bold'), T(money(p.balance), big, c, 'bold')], { alignItems: 'end', gap: 1 }),
    T(Number.isFinite(p.days) ? `预计可用 ${fmt(p.days, 0)} 天` : (p.billDate ? `截至 ${p.billDate}` : ''), 9, C.faint),
  ], { gap: 1 });
}

function message(title, body, ts) {
  return {
    type: 'widget', padding: 14, gap: 6, backgroundGradient: bg(),
    children: [
      row([icon('bolt.fill', C.brand, 13), T('网上国网', 13, C.text, 'bold'), spacer(), ...(ts ? [T(updText(ts), 10, C.dim)] : [])]),
      spacer(),
      T(title, 15, C.text, 'semibold', { maxLines: 2 }),
      T(body, 11, C.dim, 'regular', { maxLines: 4, minScale: 0.7 }),
      spacer(),
    ],
  };
}

function errLine(r, p) {
  if (!r.error && !r.busy) {
    if (p && p.balStale) return row([icon('clock.badge.exclamationmark', C.warn, 9), T(`余额未能刷新（国网繁忙），显示${Number.isFinite(p.balTs) ? ' ' + updText(p.balTs) + ' 的' : '旧'}缓存`, 8, C.warn)], { gap: 3 });
    if (p && p.dailyStale) return row([icon('clock.badge.exclamationmark', C.warn, 9), T('余额已是最新，日用电国网繁忙暂未更新', 8, C.warn)], { gap: 3 });
    return null;
  }
  return row([icon('exclamationmark.circle.fill', C.warn, 9), T(r.busy ? '正在更新…' : `更新失败，显示缓存：${r.error}`, 8, C.warn)], { gap: 3 });
}

function buildSmall(p, r) {
  const vals = p.daily.slice(-10).map((x) => x.v);
  const e = errLine(r, p);
  return {
    type: 'widget', padding: 12, gap: 5, backgroundGradient: bg(),
    children: [
      header(p, r.cache.ts, true),
      balanceBlock(p, 22),
      spacer(),
      row([
        col([T(`${dayWord(p.yesterdayKey)} ${mmdd(p.yesterdayKey)}`, 8, C.faint), row([T(fmt(p.yesterday), 13, C.text, 'bold'), T('度', 8, C.dim)], { alignItems: 'end', gap: 1 })], { gap: 0, flex: 1 }),
        col([row([T('本月', 8, C.faint), ...(p.tier ? [T(tierText(p, true), 8, tierColor(p), 'semibold')] : [])], { gap: 3 }), row([T(fmt(p.monthUse), 13, C.text, 'bold'), T('度', 8, C.dim)], { alignItems: 'end', gap: 1 })], { gap: 0, flex: 1 }),
      ], { gap: 6 }),
      e || flexBars(vals, 20),
    ],
  };
}

function buildMedium(p, r) {
  const list = p.daily.slice(-14);
  const vals = list.map((x) => x.v);
  const peak = vals.length ? Math.max(...vals) : NaN;
  const lm = p.lastMonth;
  const e = errLine(r, p);
  return {
    type: 'widget', padding: 12, gap: 6, backgroundGradient: bg(),
    children: [
      header(p, r.cache.ts, false),
      row([
        glass([balanceBlock(p, 22)], { padding: [6, 9], borderRadius: 13, width: 104, height: 58, justifyContent: 'center' }),
        statCell('sun.max.fill', C.warn, dayWord(p.yesterdayKey), fmt(p.yesterday), '度', mmdd(p.yesterdayKey)),
        statCell('calendar', C.blue, '本月', fmt(p.monthUse), '度', tierText(p), tierColor(p)),
        statCell('clock.arrow.circlepath', '#BF5AF2', '上月', fmt(lm ? lm.v : NaN, 0), '度', lm && Number.isFinite(lm.cost) ? `¥${money(lm.cost)}` : ''),
      ], { gap: 5, height: 58 }),
      glass([
        row([T(`近${list.length || 14}日`, 9, C.dim, 'medium'), T(rangeText(list), 8, C.faint), spacer(), ...(e ? [e] : [T(`日均 ${fmt(vals.length ? vals.reduce((x, y) => x + y, 0) / vals.length : NaN)}`, 8, C.dim, 'semibold'), legend(`峰值 ${fmt(peak)}`)])], { gap: 4 }),
        spacer(),
        (() => { const d = dayLabels(list); return flexBars(vals, 20, { labels: d.labels, weekend: d.weekend, strong: d.strong }); })(),
      ], { gap: 3, padding: [5, 8], borderRadius: 13, flex: 1 }),
    ],
  };
}

function monthBars(p) {
  const cn = cnNow();
  const y = cn.y;
  const ym = `${y}${String(cn.m).padStart(2, '0')}`;
  const map = {};
  (p.months || []).forEach((m) => { map[m.key] = m.v; });
  const curEnd = map[ym] > 0 ? cn.m : cn.m - 1;
  const curVals = [];
  for (let i = 1; i <= curEnd; i += 1) curVals.push(map[`${y}${String(i).padStart(2, '0')}`] || 0);
  if (cn.m >= 4 && curVals.some((v) => v > 0)) {
    return { title: `${y} 年月度用电`, vals: curVals, labels: curVals.map((_, i) => `${i + 1}月`), strong: [] };
  }
  const settled = (p.months || []).filter((m) => m.key && m.key.length === 6);
  if (!settled.length) return { title: `${y} 年月度用电`, vals: [], labels: [], strong: [] };
  const firstKey = settled[0].key;
  const lastKey = settled[settled.length - 1].key;
  let cy = Number(lastKey.slice(0, 4)), cm = Number(lastKey.slice(4, 6));
  const keys = [];
  for (let i = 0; i < 12; i++) {
    const k = `${cy}${String(cm).padStart(2, '0')}`;
    if (k < firstKey) break;
    keys.unshift(k);
    cm -= 1;
    if (cm < 1) { cm = 12; cy -= 1; }
  }
  const sameYear = keys.every((k) => k.slice(0, 4) === keys[0].slice(0, 4));
  return {
    title: sameYear ? `${keys[0].slice(0, 4)} 年月度用电` : `近 ${keys.length} 个月用电`,
    vals: keys.map((k) => map[k] || 0),
    labels: keys.map((k) => `${Number(k.slice(4, 6))}月`),
    strong: sameYear ? [] : keys.map((k) => k.slice(4, 6) === '01'),
  };
}

function buildLarge(p, r) {
  const list = p.daily.slice(-30);
  const vals = list.map((x) => x.v);
  const avg = vals.length ? vals.reduce((a, b) => a + b, 0) / vals.length : NaN;
  const peak = vals.length ? Math.max(...vals) : NaN;
  const mb = monthBars(p);
  const lm = p.lastMonth;
  const e = errLine(r, p);
  return {
    type: 'widget', padding: 12, gap: 7, backgroundGradient: bg(),
    children: [
      header(p, r.cache.ts, false),
      row([
        glass([balanceBlock(p, 28)], { padding: [8, 10], borderRadius: 14, flex: 1, height: 110, justifyContent: 'center' }),
        col([
          row([statCell('sun.max.fill', C.warn, dayWord(p.yesterdayKey), fmt(p.yesterday), '度', mmdd(p.yesterdayKey), null, 52),
            statCell('calendar', C.blue, '本月', fmt(p.monthUse), '度', tierText(p), tierColor(p), 52)], { gap: 6, height: 52 }),
          row([statCell('clock.arrow.circlepath', '#BF5AF2', '上月', fmt(lm ? lm.v : NaN, 0), '度', lm && Number.isFinite(lm.cost) ? `¥${money(lm.cost)}` : '', null, 52),
            statCell('chart.bar.fill', C.teal, '今年', fmt(p.yearUse, 0), '度', Number.isFinite(p.yearCost) ? `¥${money(p.yearCost)}` : '', null, 52)], { gap: 6, height: 52 }),
        ], { gap: 6, flex: 1.6 }),
      ], { gap: 6, height: 110 }),
      // 近30日卡片在 6.1 寸机型上只分到约 72pt 高；原来柱高 46pt + 两处间距需要约 92pt，最高的柱子会顶进标题行挡住文字。
      // 现在：卡片内间距为 0（标题与图表之间只留 3pt），柱高 34pt，整体约 75pt；月度图柱高 36→28 再让出约 7pt
      glass([
        row([icon('chart.bar.xaxis', C.brand, 10), T(`近${list.length || 30}日用电`, 10, C.text, 'semibold'), T(rangeText(list), 8, C.faint), spacer(),
          T(`日均 ${fmt(avg)}`, 9, C.dim), legend(`峰值 ${fmt(peak)}`)], { gap: 4 }),
        spacer(),
        (() => { const d = dayLabels(list); return { ...flexBars(vals, 34, { labels: d.labels, weekend: d.weekend, strong: d.strong, size: 6 }), padding: [3, 0, 0, 0] }; })(),
      ], { gap: 0, padding: [8, 10], borderRadius: 14, flex: 1 }),
      glass([
        row([icon('calendar.badge.clock', '#BF5AF2', 10), T(mb.title, 10, C.text, 'semibold'), spacer(),
          T(mb.vals.length ? `共 ${mb.vals.length} 个月` : '暂无', 9, C.dim)], { gap: 4 }),
        flexBars(mb.vals, 28, { top: '#BF5AF2', bottom: '#5E5CE6', latest: '#DA8FFF', labels: mb.labels, strong: mb.strong, size: 8 }),
      ], { gap: 4, padding: [8, 10], borderRadius: 14 }),
      e || row([icon('building.2', C.faint, 9), T(p.org || '国家电网', 8, C.faint), spacer(), T(p.billDate ? `余额截至 ${p.billDate}` : '', 8, C.faint)], { gap: 3 }),
    ],
  };
}

function buildLock(p, r, family) {
  const bal = `${p.owe ? '欠' : ''}¥${money(p.balance)}`;
  const dw = dayWord(p.yesterdayKey);
  if (family === 'accessoryInline') {
    return { type: 'widget', children: [{ type: 'text', text: `⚡ ${bal} · ${dw} ${fmt(p.yesterday)}度${p.tier ? ' · ' + tierText(p, true) : ''}`, maxLines: 1, minScale: 0.6 }] };
  }
  if (family === 'accessoryCircular') {
    return {
      type: 'widget', padding: 4,
      children: [spacer(),
        { type: 'image', src: 'sf-symbol:bolt.fill', width: 12, height: 12 },
        { type: 'text', text: p.owe ? `欠${money(p.balance)}` : money(p.balance), font: { size: 12, weight: 'bold' }, textAlign: 'center', maxLines: 1, minScale: 0.5 },
        { type: 'text', text: `${fmt(p.yesterday)}度`, font: { size: 9 }, textAlign: 'center', opacity: 0.7, maxLines: 1, minScale: 0.5 },
        spacer()],
    };
  }
  return {
    type: 'widget', padding: [2, 4], gap: 2,
    children: [
      row([{ type: 'image', src: 'sf-symbol:bolt.fill', width: 10, height: 10 }, { type: 'text', text: `电费 ${bal}`, font: { size: 'caption1', weight: 'semibold' } }, spacer()], { gap: 4 }),
      { type: 'text', text: `${dw} ${fmt(p.yesterday)}度 · 本月 ${fmt(p.monthUse)}度`, font: { size: 'caption2' }, opacity: 0.8, maxLines: 1, minScale: 0.6 },
      { type: 'text', text: [Number.isFinite(p.days) ? `可用 ${fmt(p.days, 0)} 天` : `更新 ${updText(r.cache.ts)}`, tierText(p, true)].filter(Boolean).join(' · '), font: { size: 'caption2' }, opacity: 0.7, maxLines: 1, minScale: 0.6 },
    ],
  };
}

// 解析每日通知时间（支持 "08:00"、"8:30"、"08：15"、"8点30分"、"0830"、"8" 以及逗号分隔多个时间如 "08:00,20:30"）
function parseNotifyTimes(raw) {
  const s = clean(raw) || '08:00';
  const parts = s.split(/[,，;；\s]+/).filter(Boolean);
  const out = [];
  for (const part of parts) {
    let h = NaN, m = 0;
    const m1 = part.match(/^(\d{1,2})\s*[:：.点时]\s*(\d{1,2})?\s*分?$/);
    const m2 = part.match(/^(\d{2})(\d{2})$/);
    const m3 = part.match(/^(\d{1,2})$/);
    if (m1) { h = Number(m1[1]); m = m1[2] != null && m1[2] !== '' ? Number(m1[2]) : 0; }
    else if (m2) { h = Number(m2[1]); m = Number(m2[2]); }
    else if (m3) { h = Number(m3[1]); m = 0; }
    if (Number.isInteger(h) && h >= 0 && h <= 23 && Number.isInteger(m) && m >= 0 && m <= 59) {
      const key = `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}`;
      if (!out.some((x) => x.key === key)) out.push({ h, m, key });
    }
  }
  return out.length ? out : [{ h: 8, m: 0, key: '08:00' }];
}

function readLog(ctx, key) {
  try {
    const j = ctx.storage.getJSON(key);
    if (j && typeof j === 'object') return j;
  } catch (_) {}
  try {
    const raw = ctx.storage.get(key);
    if (raw) {
      const p = JSON.parse(raw);
      if (p && typeof p === 'object') return p;
    }
  } catch (_) {}
  return {};
}

function writeLog(ctx, key, obj) {
  try { ctx.storage.setJSON(key, obj); return; } catch (_) {}
  try { ctx.storage.set(key, JSON.stringify(obj)); } catch (_) {}
}

function lowLimitOf(env) { const v = num(env.SGCC_LOW_BALANCE); return Number.isFinite(v) ? v : 20; }
function maxLowOf(env) { const v = num(env.SGCC_LOW_NOTIFY_MAX); return Number.isFinite(v) && v >= 0 ? Math.floor(v) : 1; }

// 逐个户号判断是否低余额。多户号时标为“第N户·户名/尾号”
function accountStates(r, env) {
  const list = r.cache && Array.isArray(r.cache.list) ? r.cache.list : [];
  const limit = lowLimitOf(env);
  return list.map((acc, i) => {
    const p = parse(acc);
    const isLow = limit > 0 && Boolean(p.owe || (Number.isFinite(p.balance) && p.balance < limit));
    const tail = p.consNo ? `尾号${p.consNo.replace(/\D/g, '').slice(-4) || p.consNo.slice(-4)}` : '';
    const label = list.length > 1 ? `第${i + 1}户${p.name || tail ? '·' + (p.name || tail) : ''}` : (p.name || tail || '默认户号');
    return { acc, p, isLow, label, id: md5hex(clean(p.consNo) || String(i)).slice(0, 6) };
  });
}

function sendAccountNotify(ctx, r, st, { lowWarn = false } = {}) {
  const p = st.p;
  const balStr = p.owe ? `欠费 ¥${money(p.balance)}` : `¥${money(p.balance)}`;
  const daysStr = Number.isFinite(p.days) ? `（预计可用 ${fmt(p.days, 0)} 天）` : '';

  const yWord = dayWord(p.yesterdayKey);
  const yDate = mmdd(p.yesterdayKey);
  const yCostStr = Number.isFinite(p.yesterdayCost) ? `，电费约 ¥${money(p.yesterdayCost)}` : '';
  const yStr = Number.isFinite(p.yesterday)
    ? `${yWord}${yDate ? `（${yDate}）` : ''}用电 ${fmt(p.yesterday)} 度${yCostStr}`
    : '昨日用电暂无数据';

  const mCostStr = Number.isFinite(p.monthCost) ? `（约 ¥${money(p.monthCost)}）` : '';
  const mStr = Number.isFinite(p.monthUse) ? `本月累计 ${fmt(p.monthUse)} 度${mCostStr}` : '';
  const tStr = tierText(p, false);
  const errNote = r.error
    ? `⚠️ 实时刷新失败(当前为 ${updText(r.cache && r.cache.ts)} 缓存): ${r.error}`
    : p.balStale
      ? `⚠️ 余额未能刷新（国网繁忙），为${Number.isFinite(p.balTs) ? ' ' + updText(p.balTs) + ' 的' : '旧'}缓存数据`
      : (p.dailyStale ? '⚠️ 国网日用电接口繁忙，昨日用电为上次缓存数据' : '');

  const title = lowWarn
    ? (p.owe ? '⚠️ 网上国网 · 电费欠费提醒' : '⚠️ 网上国网 · 电费余额不足提醒')
    : '⚡ 网上国网 · 每日电费播报';
  const subtitle = `${st.label}｜剩余电费 ${balStr}${daysStr}`;
  const body = [yStr, [mStr, tStr].filter(Boolean).join(' · '), errNote].filter(Boolean).join('\n');

  try {
    console.log(`[SGCC] 发送通知 -> ${title} | ${subtitle} | ${body.replace(/\n/g, ' / ')}`);
    ctx.notify({ title, subtitle, body, sound: true });
    return true;
  } catch (e) {
    console.log(`[SGCC] 通知发送异常: ${(e && e.message) || e}`);
    return false;
  }
}

// 对每个低余额户号发提醒，每户每天最多 SGCC_LOW_NOTIFY_MAX 次；skip 为已在播报里提醒过的户号。返回是否有改动
function sendLowAlerts(ctx, r, env, states, map, todayKey, skip) {
  const maxLow = maxLowOf(env);
  let changed = false;
  for (const s of states) {
    if (s === skip || !s.isLow || maxLow <= 0) continue;
    const k = `${todayKey}_low_${s.id}`;
    const n = Number(map[k] || 0);
    if (n >= maxLow) { console.log(`[SGCC] ${s.label} 余额偏低，但今日提醒次数已达上限(${maxLow})`); continue; }
    if (sendAccountNotify(ctx, r, s, { lowWarn: true })) { map[k] = n + 1; changed = true; }
  }
  return changed;
}

export default async function (ctx) {
  const env = ctx.env || {};
  globalThis.__sgEnv = env;
  // 清理旧版本 resolveEnv 留下的明文配置备份（含密码）
  try { const old = ctx.storage.getJSON('sgcc_hark_env_sync'); if (old && typeof old === 'object' && Object.keys(old).length) ctx.storage.setJSON('sgcc_hark_env_sync', {}); } catch (_) {}

  // 1. 每日定时电费通知任务（支持精确到时:分，如 08:00、08:30）
  if (clean(env.SGCC_NOTIFY_TASK) === 'true') {
    if (clean(env.SGCC_NOTIFY_ENABLED || 'true') === 'false') return;
    const username = clean(env.SGCC_USERNAME);
    if (!username || (!clean(env.SGCC_PASSWORD) && !clean(env.SGCC_SMS))) return;
    const todayKey = cnYmdKey(0);
    const yesterdayKey = cnYmdKey(-1);
    const notifyStoreKey = uk('sgcc_hark_notify_log', username);
    const notifiedMap = readLog(ctx, notifyStoreKey);

    let slotKey = '';
    const rawTime = clean(env.SGCC_NOTIFY_TIME);
    if (notifiedMap._lastRawTime !== rawTime) {
      delete notifiedMap[`${todayKey}_manual_test`];
      notifiedMap._lastRawTime = rawTime;
      writeLog(ctx, notifyStoreKey, notifiedMap);
    }
    if (rawTime.toLowerCase() === 'now' || rawTime === '立即') {
      const k = `${todayKey}_manual_test`;
      if (!notifiedMap[k]) slotKey = k;
    } else {
      // 按 SGCC_NOTIFY_TIME（HH:MM）匹配；iOS 后台任务常会延迟几分钟，允许设定时间后 30 分钟内补发（含跨午夜，如 23:50→00:05），
      // 每个时段当天只发一次（下方会先写入已发标记），不会重复弹窗；未命中时段静默退出，避免每分钟刷屏日志
      const now = cnNow();
      const times = parseNotifyTimes(rawTime);
      const nowMins = now.h * 60 + now.min;
      for (const t of times) {
        const target = t.h * 60 + t.m;
        const todaySlot = `${todayKey}_${t.key}`;
        const prevSlot = `${yesterdayKey}_${t.key}`;
        if (nowMins >= target && nowMins <= target + 30 && !notifiedMap[todaySlot]) {
          slotKey = todaySlot;
          break;
        }
        if (nowMins < 30 && target >= 1410 && (nowMins + 1440 - target) <= 30 && !notifiedMap[prevSlot]) {
          slotKey = prevSlot;
          break;
        }
      }
    }
    if (!slotKey || notifiedMap[slotKey]) return;

    console.log(`[SGCC每日通知] 命中设定时间(${slotKey})，开始强制刷新最新电费并推送...`);
    // 先写入已触发标记，防止并发或重复触发
    const nextMap = { _lastRawTime: rawTime };
    Object.keys(notifiedMap).forEach((k) => { if (k.startsWith(todayKey) || k.startsWith(yesterdayKey)) nextMap[k] = notifiedMap[k]; });
    nextMap[slotKey] = Date.now();
    writeLog(ctx, notifyStoreKey, nextMap);

    // 到点发送每日通知时，强制向国网拉取一次最新数据（同时把小组件缓存也刷新成最新出账余额）
    const r = await getData(ctx, true);
    if (r.error && /验证|密码|账号/.test(r.error) && (!r.cache || !r.cache.list)) {
      try { ctx.notify({ title: '网上国网', body: r.error.slice(0, 120) }); } catch (_) {}
      return;
    }
    const states = accountStates(r, env);
    if (!states.length) return;
    // 每日播报：模块「户号」选中的那一户（默认第一户）；它若低余额且未超当日上限，播报标题直接变为余额不足提醒
    const pickedAcc = pickAccount(r.cache.list, env.SGCC_ACCOUNT).acc;
    const main = states.find((s) => s.acc === pickedAcc) || states[0];
    const maxLow = maxLowOf(env);
    const mainKey = `${todayKey}_low_${main.id}`;
    const mainLow = main.isLow && maxLow > 0 && Number(nextMap[mainKey] || 0) < maxLow;
    if (sendAccountNotify(ctx, r, main, { lowWarn: mainLow }) && mainLow) nextMap[mainKey] = Number(nextMap[mainKey] || 0) + 1;
    // 其余户号：低于阈值的单独提醒
    sendLowAlerts(ctx, r, env, states, nextMap, todayKey, main);
    writeLog(ctx, notifyStoreKey, nextMap);
    return;
  }

  // 2. 后台定时静默更新缓存任务（同时逐户检查低余额，按每户每日上限提醒）
  if (clean(env.SGCC_SCHEDULE) === 'true') {
    console.log('[SGCC定时更新] 开始执行后台定时刷新任务...');
    const r = await getData(ctx, true);
    if (r.error && /验证|密码|账号|短信登录|RK007|RK008/.test(r.error)) {
      try { ctx.notify({ title: '网上国网', body: r.error.slice(0, 120) }); } catch (_) {}
      return;
    }
    const states = accountStates(r, env);
    if (states.some((s) => s.isLow) && maxLowOf(env) > 0) {
      const now = cnNow();
      const todayKey = `${now.y}${String(now.m).padStart(2, '0')}${String(now.d).padStart(2, '0')}`;
      const notifyStoreKey = uk('sgcc_hark_notify_log', clean(env.SGCC_USERNAME) || 'default');
      const notifiedMap = readLog(ctx, notifyStoreKey);
      const nextMap = {};
      Object.keys(notifiedMap).forEach((k) => { if (k.startsWith(todayKey) || k === '_lastRawTime') nextMap[k] = notifiedMap[k]; });
      if (sendLowAlerts(ctx, r, env, states, nextMap, todayKey, null)) writeLog(ctx, notifyStoreKey, nextMap);
    }
    return;
  }

  // 3. 桌面与锁屏小组件渲染
  const family = ctx.widgetFamily || 'systemMedium';
  const r = await getData(ctx, false);
  if (!r.configured) return message('还没填写账号', '到 Egern「工具 → 模块 → 网上国网」里填写网上国网的手机号和密码，保存后刷新小组件。');
  if (!r.cache || !r.cache.list) return message('暂时取不到数据', r.error || '请稍后刷新', null);
  const picked = pickAccount(r.cache.list, env.SGCC_ACCOUNT);
  const acc = picked.acc;
  if (!acc) return message('没有绑定户号', '请先在网上国网 App 里绑定用电户号。', r.cache.ts);
  const p = parse(acc);
  p.miss = picked.miss;
  p.login = clean(env.SGCC_USERNAME).slice(-4);
  p.count = r.cache.list.length;
  p.index = r.cache.list.indexOf(acc) + 1;
  console.log(`[SGCC小组件] 渲染(${family}) | 省份=${p.region || ''}(${p.tier ? TIER_CN[p.tier.lv] : '无阶梯'} ¥${fmtPrice(p.unitPrice)}) | 余额=¥${money(p.balance)}(prepay=${p.prepay}) | ${dayWord(p.yesterdayKey)}(${p.yesterdayKey})=${fmt(p.yesterday)}度 | 缓存时间=${updText(r.cache.ts)}`);
  if (family.startsWith('accessory')) return buildLock(p, r, family);
  if (family === 'systemSmall') return buildSmall(p, r);
  if (family === 'systemMedium') return buildMedium(p, r);
  return buildLarge(p, r);
}
