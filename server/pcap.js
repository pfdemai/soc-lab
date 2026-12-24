// Fabrique une vraie capture lisible par Wireshark : balises HTTP et navigation ordinaire.
import { hote, SITES } from './monde.js';
const ip4 = (s) => Buffer.from(s.split('.').map(Number));
function somme(b) { let s = 0; for (let i = 0; i < b.length; i += 2) s += (b[i] << 8) | (b[i + 1] ?? 0); while (s >> 16) s = (s & 0xffff) + (s >> 16); return ~s & 0xffff; }
function trame(src, dst, sp, dp, seq, ack, flags, data = Buffer.alloc(0)) {
  const eth = Buffer.from('02000a0a0a0102000a0a0afe0800', 'hex'); const i = Buffer.alloc(20), t = Buffer.alloc(20);
  i[0] = 0x45; i.writeUInt16BE(40 + data.length, 2); i[8] = 64; i[9] = 6; ip4(src).copy(i, 12); ip4(dst).copy(i, 16); i.writeUInt16BE(somme(i), 10);
  t.writeUInt16BE(sp, 0); t.writeUInt16BE(dp, 2); t.writeUInt32BE(seq >>> 0, 4); t.writeUInt32BE(ack >>> 0, 8); t[12] = 0x50; t[13] = flags; t.writeUInt16BE(64240, 14);
  const ps = Buffer.concat([ip4(src), ip4(dst), Buffer.from([0, 6, 0, 0])]); ps.writeUInt16BE(20 + data.length, 10); t.writeUInt16BE(somme(Buffer.concat([ps, t, data])), 16);
  return Buffer.concat([eth, i, t, data]);
}
export function capture(c, fin) {
  const p = [], cl = hote(c.c2.victime.poste).ip; let port = 50100;
  const echange = (t, dst, req, rep) => {
    const sp = port++, a = 1000 * port, b = 7000 * port, q = Buffer.from(req), r = Buffer.from(rep), n = (dt, f) => p.push([t + dt, f]);
    n(0, trame(cl, dst, sp, 80, a, 0, 2)); n(0.02, trame(dst, cl, 80, sp, b, a + 1, 18)); n(0.021, trame(cl, dst, sp, 80, a + 1, b + 1, 16)); n(0.022, trame(cl, dst, sp, 80, a + 1, b + 1, 24, q));
    n(0.05, trame(dst, cl, 80, sp, b + 1, a + 1 + q.length, 24, r)); n(0.06, trame(cl, dst, sp, 80, a + 1 + q.length, b + 1 + r.length, 17)); n(0.08, trame(dst, cl, 80, sp, b + 1 + r.length, a + 2 + q.length, 17)); n(0.081, trame(cl, dst, sp, 80, a + 2 + q.length, b + 2 + r.length, 16));
  };
  const http = (corps) => `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${Buffer.byteLength(corps)}\r\n\r\n${corps}`; const t0 = fin - 5 * 3600;
  for (let k = 0; k < 20; k++) echange(t0 + k * c.c2.pas, c.c2.ip, `GET /v2/etat HTTP/1.1\r\nHost: ${c.c2.domaine}\r\nUser-Agent: Mozilla/5.0 (compatible)\r\n\r\n`, http(k === 13 ? `tache=${c.c2.ordre}` : 'attente'));
  for (let k = 0; k < 30; k++) { const [d, i] = SITES[k % SITES.length]; echange(t0 + k * 37 + 11, i, `GET /actus HTTP/1.1\r\nHost: ${d}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n`, http(`<html><title>${d}</title></html>`)); }
  p.sort((x, y) => x[0] - y[0]); const tete = Buffer.alloc(24); tete.writeUInt32LE(0xa1b2c3d4, 0); tete.writeUInt16LE(2, 4); tete.writeUInt16LE(4, 6); tete.writeUInt32LE(65535, 16); tete.writeUInt32LE(1, 20);
  return Buffer.concat([tete, ...p.flatMap(([t, f]) => { const h = Buffer.alloc(16); h.writeUInt32LE(Math.floor(t), 0); h.writeUInt32LE(Math.floor((t % 1) * 1e6), 4); h.writeUInt32LE(f.length, 8); h.writeUInt32LE(f.length, 12); return [h, f]; })]);
}
