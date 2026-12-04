from pathlib import Path
import zipfile, json, textwrap, os

base = Path("/mnt/data/copy-laundry-multiuser")
(base/"public").mkdir(parents=True, exist_ok=True)

server = r'''import express from "express";
import Database from "better-sqlite3";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";
import path from "path";
import { fileURLToPath } from "url";

dotenv.config();
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

const DB_FILE = process.env.DB_FILE || "copy-laundry.db";
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("JWT_SECRET wajib diisi dengan string acak minimal 32 karakter.");
  process.exit(1);
}
const db = new Database(DB_FILE);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'staff',
 active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 nota TEXT UNIQUE NOT NULL,
 nama TEXT NOT NULL,
 wa TEXT NOT NULL,
 layanan TEXT NOT NULL,
 berat REAL NOT NULL,
 harga INTEGER NOT NULL,
 total INTEGER NOT NULL,
 dibayar INTEGER NOT NULL DEFAULT 0,
 catatan TEXT DEFAULT '',
 status TEXT NOT NULL DEFAULT 'Diterima',
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 created_by INTEGER,
 FOREIGN KEY(created_by) REFERENCES users(id)
);
`);
const statuses = ["Diterima", "Diproses", "Disetrika", "Siap Diambil", "Selesai"];
const now = () => new Date().toISOString();
const adminUsername = process.env.ADMIN_USERNAME || "admin";
const adminPassword = process.env.ADMIN_PASSWORD;
if (!adminPassword || adminPassword.length < 12) {
  console.error("ADMIN_PASSWORD wajib diisi minimal 12 karakter.");
  process.exit(1);
}
const adminExists = db.prepare("SELECT id FROM users WHERE username=?").get(adminUsername);
if (!adminExists) {
  db.prepare("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)")
    .run(adminUsername, bcrypt.hashSync(adminPassword, 12), "admin", now());
  console.log(`Akun admin awal dibuat: ${adminUsername}`);
}

function auth(req, res, next) {
  const raw = req.headers.authorization || "";
  const token = raw.startsWith("Bearer ") ? raw.slice(7) : "";
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    const user = db.prepare("SELECT id,username,role,active FROM users WHERE id=?").get(payload.id);
    if (!user || !user.active) return res.status(401).json({ error: "Sesi tidak berlaku." });
    req.user = user;
    next();
  } catch {
    return res.status(401).json({ error: "Silakan login kembali." });
  }
}
const adminOnly = (req,res,next) => req.user?.role === "admin" ? next() : res.status(403).json({error:"Hanya admin yang boleh melakukan tindakan ini."});
const cleanWa = value => {
  let n = String(value || "").replace(/\D/g, "");
  if (n.startsWith("0")) n = "62" + n.slice(1);
  else if (n.startsWith("8")) n = "62" + n;
  return n;
};
const settings = {
  name: process.env.BUSINESS_NAME || "Copy Laundry",
  address: process.env.BUSINESS_ADDRESS || "Jl. Jend. Sudirman, Dekat Bundaran Pelabuhan Pangulubelo, Kab. Wakatobi",
  phone: process.env.BUSINESS_PHONE || "6282143816365",
  defaultPrice: Number(process.env.DEFAULT_PRICE || 16000)
};
app.get("/api/health", (_req,res)=>res.json({ok:true}));
app.get("/api/config", (_req,res)=>res.json({business:settings, statuses}));
app.post("/api/login", (req,res)=>{
  const {username,password}=req.body || {};
  const user=db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(String(username||"").trim());
  if(!user || !bcrypt.compareSync(String(password||""),user.password_hash)) return res.status(401).json({error:"Username atau password salah."});
  const token=jwt.sign({id:user.id},JWT_SECRET,{expiresIn:"12h"});
  res.json({token,user:{id:user.id,username:user.username,role:user.role}});
});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));
app.post("/api/logout",(_req,res)=>res.json({ok:true}));
app.get("/api/orders",auth,(_req,res)=>{
  res.json(db.prepare(`SELECT o.*,u.username AS dibuat_oleh FROM orders o LEFT JOIN users u ON u.id=o.created_by ORDER BY o.id DESC`).all());
});
app.post("/api/orders",auth,(req,res)=>{
  try{
    const {nama,wa,layanan,berat,harga,dibayar=0,catatan=""}=req.body||{};
    const kg=Number(berat), rate=Number(harga), paid=Number(dibayar);
    if(!String(nama||"").trim() || !cleanWa(wa) || !layanan || !(kg>0) || !(rate>=0) || !(paid>=0)) return res.status(400).json({error:"Periksa kembali data transaksi."});
    const total=Math.round(kg*rate);
    if(paid>total) return res.status(400).json({error:"Pembayaran awal tidak boleh melebihi total tagihan."});
    const stamp=now(), nota=`CL-${Date.now().toString().slice(-8)}`;
    const info=db.prepare(`INSERT INTO orders(nota,nama,wa,layanan,berat,harga,total,dibayar,catatan,status,created_at,updated_at,created_by)
      VALUES(@nota,@nama,@wa,@layanan,@berat,@harga,@total,@dibayar,@catatan,'Diterima',@created_at,@updated_at,@created_by)`).run({
      nota,nama:String(nama).trim(),wa:cleanWa(wa),layanan:String(layanan),berat:kg,harga:rate,total,dibayar:paid,
      catatan:String(catatan||""),created_at:stamp,updated_at:stamp,created_by:req.user.id
    });
    res.status(201).json(db.prepare("SELECT * FROM orders WHERE id=?").get(info.lastInsertRowid));
  }catch(e){res.status(500).json({error:e.message});}
});
app.patch("/api/orders/:id/status",auth,(req,res)=>{
  const {status}=req.body||{};
  if(!statuses.includes(status)) return res.status(400).json({error:"Status tidak dikenal."});
  const info=db.prepare("UPDATE orders SET status=?,updated_at=? WHERE id=?").run(status,now(),req.params.id);
  if(!info.changes) return res.status(404).json({error:"Pesanan tidak ditemukan."});
  res.json(db.prepare("SELECT * FROM orders WHERE id=?").get(req.params.id));
});
app.patch("/api/orders/:id/payment",auth,(req,res)=>{
  const paid=Number(req.body?.dibayar);
  if(!(paid>=0)) return res.status(400).json({error:"Nominal pembayaran tidak valid."});
  const order=db.prepare("SELECT total FROM orders WHERE id=?").get(req.params.id);
  if(!order) return res.status(404).json({error:"Pesanan tidak ditemukan."});
  if(paid>order.total) return res.status(400).json({error:"Pembayaran tidak boleh melebihi total tagihan."});
  db.prepare("UPDATE orders SET dibayar=?,updated_at=? WHERE id=?").run(paid,now(),req.params.id);
  res.json(db.prepare("SELECT * FROM orders WHERE id=?").get(req.params.id));
});
app.delete("/api/orders/:id",auth,adminOnly,(req,res)=>{
  const info=db.prepare("DELETE FROM orders WHERE id=?").run(req.params.id);
  if(!info.changes) return res.status(404).json({error:"Pesanan tidak ditemukan."});
  res.json({ok:true});
});
app.get("/api/users",auth,adminOnly,(_req,res)=>{
  res.json(db.prepare("SELECT id,username,role,active,created_at FROM users ORDER BY id").all());
});
app.post("/api/users",auth,adminOnly,(req,res)=>{
  const {username,password,role="staff"}=req.body||{};
  if(!/^[a-zA-Z0-9_.-]{3,32}$/.test(String(username||""))) return res.status(400).json({error:"Username 3–32 karakter: huruf, angka, titik, garis bawah atau minus."});
  if(String(password||"").length<12) return res.status(400).json({error:"Password minimal 12 karakter."});
  if(!["admin","staff"].includes(role)) return res.status(400).json({error:"Peran tidak valid."});
  try{
    const info=db.prepare("INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,?)").run(username,bcrypt.hashSync(password,12),role,now());
    res.status(201).json({id:info.lastInsertRowid,username,role,active:1});
  }catch(e){res.status(409).json({error:"Username sudah digunakan."});}
});
app.patch("/api/users/:id/active",auth,adminOnly,(req,res)=>{
  const active=req.body?.active?1:0;
  if(Number(req.params.id)===req.user.id && !active) return res.status(400).json({error:"Admin yang sedang login tidak dapat menonaktifkan akunnya sendiri."});
  const info=db.prepare("UPDATE users SET active=? WHERE id=?").run(active,req.params.id);
  if(!info.changes) return res.status(404).json({error:"Pengguna tidak ditemukan."});
  res.json({ok:true});
});
app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
const port=Number(process.env.PORT||3000);
app.listen(port,()=>console.log(`Copy Laundry aktif pada port ${port}`));
'''

html = r'''<!doctype html>
<html lang="id"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0f766e"><link rel="manifest" href="/manifest.json"><title>Copy Laundry</title>
<style>
:root{--g:#0f766e;--d:#134e4a;--bg:#f3f7f7;--ink:#183334;--muted:#718181;--line:#e2ebea}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px system-ui,-apple-system,Segoe UI,sans-serif}
header{background:linear-gradient(120deg,var(--g),var(--d));color:white;padding:16px;display:flex;justify-content:space-between;align-items:center;gap:10px}.brand{font-weight:850;font-size:22px}
.wrap{max-width:1200px;margin:auto;padding:13px}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:10px;margin-bottom:13px}.card,.panel{background:white;border:1px solid var(--line);border-radius:15px;padding:14px;box-shadow:0 5px 18px #163b390c}
.k{font-size:12px;color:var(--muted)}.v{font-size:22px;font-weight:850;margin-top:4px}.cols{display:grid;grid-template-columns:330px 1fr;gap:13px}h2{font-size:17px;margin:0 0 12px}
label{display:block;font-size:12px;font-weight:750;margin:10px 0 5px}input,select,textarea{width:100%;border:1px solid #d5e1df;border-radius:10px;padding:11px;background:white;color:var(--ink);font:inherit}
button{border:0;border-radius:10px;padding:10px 12px;font:700 13px system-ui;cursor:pointer;background:var(--g);color:white}.secondary{background:#e8f3f1;color:var(--d)}.wa{background:#20b85a;color:white}.danger{background:#fff0ef;color:#b42318}.full{width:100%;margin-top:13px}
.tablewrap{overflow:auto}table{border-collapse:collapse;width:100%;min-width:750px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:10px 7px;font-size:12px;vertical-align:top}th{color:var(--muted);font-size:10px;text-transform:uppercase}.pill{display:inline-block;border-radius:20px;background:#e8f3f1;color:var(--d);padding:5px 8px;font-size:10px;font-weight:750}
.actions{display:flex;gap:5px;flex-wrap:wrap}.actions button{padding:7px 9px;font-size:10px}.hint{font-size:11px;color:var(--muted);line-height:1.5}.notice{display:none;margin-bottom:12px;padding:10px;border-radius:10px;background:#eef7ff;color:#14528a;font-size:13px}
.topline{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px}.search{max-width:220px}.login{max-width:400px;margin:9vh auto;padding:22px}.hidden{display:none!important}.tabs{display:flex;gap:7px;flex-wrap:wrap;margin-bottom:12px}.tabs button{background:#e8f3f1;color:var(--d)}.tabs button.active{background:var(--g);color:white}.userrow{display:flex;justify-content:space-between;align-items:center;padding:10px 0;border-bottom:1px solid var(--line)}
@media(max-width:820px){.cards{grid-template-columns:repeat(2,1fr)}.cols{grid-template-columns:1fr}.wrap{padding:10px}.card,.panel{padding:12px}.v{font-size:19px}}
</style></head><body>
<header><div><div class="brand">🧺 <span id="shopTitle">Copy Laundry</span></div><small>Pesanan tersinkronisasi untuk admin & karyawan</small></div><div style="text-align:right"><small id="who"></small><br><button id="logout" class="secondary hidden" style="margin-top:5px">Keluar</button></div></header>
<section id="loginView" class="panel login">
<h2>Masuk ke Copy Laundry</h2><p class="hint">Gunakan akun yang diberikan admin laundry.</p>
<form id="loginForm"><label>Username</label><input id="username" autocomplete="username" required><label>Password</label><input id="password" type="password" autocomplete="current-password" required><button class="full">Login</button></form>
<div id="loginError" class="hint" style="color:#b42318;margin-top:9px"></div>
</section>
<main id="appView" class="wrap hidden">
<div id="notice" class="notice"></div>
<section class="cards">
<div class="card"><div class="k">Total pesanan</div><div class="v" id="totalCount">0</div></div>
<div class="card"><div class="k">Sedang diproses</div><div class="v" id="processCount">0</div></div>
<div class="card"><div class="k">Siap diambil</div><div class="v" id="readyCount">0</div></div>
<div class="card"><div class="k">Total tagihan</div><div class="v" id="revenue">Rp0</div></div>
</section>
<div class="tabs"><button class="active" id="ordersTab" onclick="showTab('orders')">Pesanan</button><button id="usersTab" class="hidden" onclick="showTab('users')">Kelola pengguna</button></div>
<section id="ordersPanel" class="cols">
<div class="panel"><h2>＋ Transaksi baru</h2>
<form id="orderForm">
<label>Nama pelanggan</label><input id="nama" required>
<label>Nomor WhatsApp</label><input id="wa" inputmode="tel" placeholder="08xxxxxxxxxx" required>
<label>Jenis layanan</label><select id="layanan"><option>Cuci + Setrika</option><option>Cuci Kering</option><option>Setrika</option><option>Express</option></select>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px"><div><label>Berat (kg)</label><input id="berat" type="number" min=".1" step=".1" value="1" required></div><div><label>Harga/kg (Rp)</label><input id="harga" type="number" min="0" value="16000" required></div></div>
<label>Pembayaran awal (Rp)</label><input id="dibayar" type="number" min="0" value="0">
<label>Catatan pakaian</label><textarea id="catatan" rows="2" placeholder="Contoh: 6 celana, 13 baju"></textarea>
<div class="hint" style="margin-top:8px">Perkiraan total: <b id="preview">Rp16.000</b></div><button class="full">Simpan transaksi</button>
</form><p class="hint">Pesan WhatsApp disiapkan otomatis. Petugas memeriksa lalu menekan Kirim di WhatsApp Business.</p></div>
<div class="panel"><div class="topline"><h2 style="margin:0">📋 Daftar pesanan</h2><input class="search" id="search" placeholder="Cari nama / nota"></div>
<div class="tablewrap"><table><thead><tr><th>Nota / Tanggal</th><th>Pelanggan</th><th>Layanan</th><th>Total / Sisa</th><th>Status</th><th>Aksi</th></tr></thead><tbody id="rows"></tbody></table></div>
<p class="hint">Data disimpan di server dan dibaca ulang otomatis setiap 10 detik pada semua perangkat yang login.</p></div>
</section>
<section id="usersPanel" class="panel hidden"><h2>Kelola akun karyawan</h2><form id="userForm" style="max-width:480px"><label>Username baru</label><input id="newUsername" required minlength="3"><label>Password sementara (minimal 12 karakter)</label><input id="newPassword" type="password" required minlength="12"><label>Peran</label><select id="newRole"><option value="staff">Karyawan</option><option value="admin">Admin</option></select><button class="full">Buat akun</button></form><div id="userRows" style="margin-top:15px"></div></section>
</main>
<script>
const $=id=>document.getElementById(id), money=n=>'Rp'+new Intl.NumberFormat('id-ID').format(Number(n||0));
let token=localStorage.getItem('cl_token')||'', me=null, cfg=null, orders=[];
const headers=()=>({'Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})});
async function api(url,opts={}){const r=await fetch(url,{...opts,headers:{...headers(),...(opts.headers||{})}});let j={};try{j=await r.json()}catch{}if(r.status===401&&url!='/api/login'){logout(false);throw Error('Sesi berakhir, silakan login lagi.')}if(!r.ok)throw Error(j.error||'Permintaan gagal.');return j}
function note(s){$('notice').textContent=s;$('notice').style.display='block';setTimeout(()=>$('notice').style.display='none',5000)}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
function cleanWa(s){let n=String(s||'').replace(/\D/g,'');if(n.startsWith('0'))n='62'+n.slice(1);else if(n.startsWith('8'))n='62'+n;return n}
function date(s){return new Date(s).toLocaleString('id-ID',{dateStyle:'medium',timeStyle:'short'})}
async function init(){try{cfg=await api('/api/config');$('shopTitle').textContent=cfg.business.name;$('harga').value=cfg.business.defaultPrice;const data=await api('/api/me');me=data.user;showApp();await loadOrders();}catch(e){if(token){logout(false)} }}
function showApp(){$('loginView').classList.add('hidden');$('appView').classList.remove('hidden');$('logout').classList.remove('hidden');$('who').textContent=me.username+' · '+(me.role==='admin'?'Admin':'Karyawan');$('usersTab').classList.toggle('hidden',me.role!=='admin')}
function logout(show=true){token='';me=null;localStorage.removeItem('cl_token');$('appView').classList.add('hidden');$('loginView').classList.remove('hidden');$('logout').classList.add('hidden');$('who').textContent='';if(show)note('Anda sudah keluar.')}
$('loginForm').addEventListener('submit',async e=>{e.preventDefault();$('loginError').textContent='';try{const r=await api('/api/login',{method:'POST',body:JSON.stringify({username:$('username').value,password:$('password').value})});token=r.token;localStorage.setItem('cl_token',token);me=r.user;showApp();await loadOrders()}catch(e){$('loginError').textContent=e.message}});
$('logout').onclick=()=>logout();
async function loadOrders(){orders=await api('/api/orders');render()}
function render(){
 $('totalCount').textContent=orders.length;$('processCount').textContent=orders.filter(x=>['Diproses','Disetrika'].includes(x.status)).length;$('readyCount').textContent=orders.filter(x=>x.status==='Siap Diambil').length;$('revenue').textContent=money(orders.reduce((a,x)=>a+x.total,0));
 const q=$('search').value.toLowerCase();
 $('rows').innerHTML=orders.filter(x=>(x.nama+x.nota).toLowerCase().includes(q)).map(x=>`<tr><td><b>${esc(x.nota)}</b><br><span class="k">${date(x.created_at)}</span></td><td><b>${esc(x.nama)}</b><br><span class="k">${esc(x.wa)}</span></td><td>${esc(x.layanan)}<br><span class="k">${x.berat} kg</span></td><td><b>${money(x.total)}</b><br><span class="k">Sisa ${money(x.total-x.dibayar)}</span></td><td><span class="pill">${esc(x.status)}</span></td><td><div class="actions"><button class="wa" onclick="sendWa(${x.id})">WhatsApp</button><button class="secondary" onclick="changeStatus(${x.id})">Status</button><button class="secondary" onclick="payment(${x.id})">Bayar</button>${me.role==='admin'?`<button class="danger" onclick="removeOrder(${x.id})">Hapus</button>`:''}</div></td></tr>`).join('')||'<tr><td colspan="6" class="k">Belum ada pesanan.</td></tr>';
}
$('search').addEventListener('input',render);
$('berat').addEventListener('input',preview);$('harga').addEventListener('input',preview);
function preview(){$('preview').textContent=money((+$('berat').value||0)*(+$('harga').value||0))}
$('orderForm').addEventListener('submit',async e=>{e.preventDefault();try{const x=await api('/api/orders',{method:'POST',body:JSON.stringify({nama:$('nama').value,wa:$('wa').value,layanan:$('layanan').value,berat:$('berat').value,harga:$('harga').value,dibayar:$('dibayar').value,catatan:$('catatan').value})});$('orderForm').reset();$('berat').value=1;$('harga').value=cfg.business.defaultPrice;$('dibayar').value=0;preview();await loadOrders();note('Nota '+x.nota+' tersimpan. Tekan WhatsApp untuk mengirim pesan.')}catch(e){note(e.message)}});
function waMessage(x){const remaining=x.total-x.dibayar;const statusText={'Diterima':'Pesanan laundry Anda telah kami terima. Terima kasih telah mempercayakan pakaian Anda kepada kami.','Diproses':'Pakaian Anda saat ini sedang dalam proses pencucian.','Disetrika':'Pakaian telah selesai dicuci dan sedang disetrika, dilipat, serta diperiksa.','Siap Diambil':'Kabar baik! Laundry Anda telah SELESAI dan siap diambil di outlet kami.','Selesai':'Pesanan Anda telah selesai diserahkan. Terima kasih telah menggunakan layanan kami.'};return `🧺 *${cfg.business.name.toUpperCase()}*\n${cfg.business.address}\n\nHalo, Bapak/Ibu ${x.nama}.\n\n📋 *INFORMASI PESANAN*\nNomor nota: ${x.nota}\nTanggal terima: ${date(x.created_at)}\nLayanan: ${x.layanan}\nBerat: ${x.berat} kg\n${x.catatan?'Keterangan: '+x.catatan+'\n':''}\n💰 *RINCIAN BIAYA*\nTotal: ${money(x.total)}\nPembayaran: ${money(x.dibayar)}\nSisa: ${money(remaining)}\n\n📌 *STATUS: ${x.status.toUpperCase()}*\n${statusText[x.status]}\n\nTerima kasih atas kepercayaan Anda.\n*${cfg.business.name}*`}
function sendWa(id){const x=orders.find(o=>o.id===id);const n=cleanWa(x.wa);if(!n)return note('Nomor WhatsApp tidak valid.');window.open('https://wa.me/'+n+'?text='+encodeURIComponent(waMessage(x)),'_blank','noopener')}
async function changeStatus(id){const x=orders.find(o=>o.id===id);const s=prompt('Status baru:\n'+cfg.statuses.join(' / '),x.status);if(!s)return;if(!cfg.statuses.includes(s))return note('Status tidak dikenal.');try{await api('/api/orders/'+id+'/status',{method:'PATCH',body:JSON.stringify({status:s})});await loadOrders();note('Status diperbarui. Tekan WhatsApp untuk mengabari pelanggan.')}catch(e){note(e.message)}}
async function payment(id){const x=orders.find(o=>o.id===id);const v=prompt('Jumlah pembayaran yang sudah diterima (Rp):',x.dibayar);if(v===null)return;try{await api('/api/orders/'+id+'/payment',{method:'PATCH',body:JSON.stringify({dibayar:Number(v)})});await loadOrders();note('Pembayaran diperbarui.')}catch(e){note(e.message)}}
async function removeOrder(id){if(!confirm('Hapus transaksi ini?'))return;try{await api('/api/orders/'+id,{method:'DELETE'});await loadOrders();note('Transaksi dihapus.')}catch(e){note(e.message)}}
function showTab(tab){$('ordersPanel').classList.toggle('hidden',tab!=='orders');$('usersPanel').classList.toggle('hidden',tab!=='users');$('ordersTab').classList.toggle('active',tab==='orders');$('usersTab').classList.toggle('active',tab==='users');if(tab==='users')loadUsers()}
async function loadUsers(){try{const users=await api('/api/users');$('userRows').innerHTML=users.map(u=>`<div class="userrow"><div><b>${esc(u.username)}</b><br><span class="k">${u.role==='admin'?'Admin':'Karyawan'} · ${u.active?'Aktif':'Nonaktif'}</span></div>${u.id!==me.id?`<button class="secondary" onclick="toggleUser(${u.id},${u.active?0:1})">${u.active?'Nonaktifkan':'Aktifkan'}</button>`:''}</div>`).join('')}catch(e){note(e.message)}}
$('userForm').addEventListener('submit',async e=>{e.preventDefault();try{await api('/api/users',{method:'POST',body:JSON.stringify({username:$('newUsername').value,password:$('newPassword').value,role:$('newRole').value})});$('userForm').reset();await loadUsers();note('Akun baru berhasil dibuat. Berikan username dan password kepada karyawan secara aman.')}catch(e){note(e.message)}});
async function toggleUser(id,active){try{await api('/api/users/'+id+'/active',{method:'PATCH',body:JSON.stringify({active})});await loadUsers()}catch(e){note(e.message)}}
init();setInterval(()=>{if(token&&!$('appView').classList.contains('hidden'))loadOrders().catch(()=>{})},10000);
if('serviceWorker'in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>{});
</script></body></html>'''

package={"name":"copy-laundry-multiuser","version":"2.0.0","type":"module","scripts":{"start":"node server.js"},"engines":{"node":">=20"},"dependencies":{"bcryptjs":"^2.4.3","better-sqlite3":"^11.8.1","dotenv":"^16.4.7","express":"^4.21.2","jsonwebtoken":"^9.0.2"}}
env='''PORT=3000
BUSINESS_NAME=Copy Laundry
BUSINESS_ADDRESS=Jl. Jend. Sudirman, Dekat Bundaran Pelabuhan Pangulubelo, Kab. Wakatobi
BUSINESS_PHONE=6282143816365
DEFAULT_PRICE=16000
DB_FILE=/var/data/copy-laundry.db

# WAJIB diganti sebelum deploy:
ADMIN_USERNAME=admin
ADMIN_PASSWORD=GANTI_DENGAN_PASSWORD_PANJANG_MINIMAL_12_KARAKTER
JWT_SECRET=GANTI_DENGAN_SECRET_ACAK_MINIMAL_32_KARAKTER
'''
manifest={"name":"Copy Laundry","short_name":"Copy Laundry","start_url":"/","display":"standalone","background_color":"#f3f7f7","theme_color":"#0f766e"}
sw="""const C='copy-laundry-v2';self.addEventListener('install',e=>e.waitUntil(caches.open(C).then(c=>c.addAll(['/','/manifest.json']))));self.addEventListener('fetch',e=>{if(e.request.method==='GET'&&new URL(e.request.url).origin===location.origin)e.respondWith(fetch(e.request).catch(()=>caches.match(e.request))) });"""
readme='''# Copy Laundry — Multi-HP / Multi-user

## Yang tersedia
- Satu database server untuk semua HP admin dan karyawan.
- Login dengan username/password.
- Admin dapat membuat akun admin/karyawan dan menonaktifkan akun.
- Dashboard transaksi, status, pembayaran, pencarian, nomor nota otomatis.
- Status laundry: Diterima, Diproses, Disetrika, Siap Diambil, Selesai.
- Tombol WhatsApp membuka chat WhatsApp/WhatsApp Business dengan pesan nota/status yang sudah diisi. Petugas tetap menekan tombol Kirim.
- Sinkronisasi daftar pesanan otomatis setiap 10 detik.
- Data SQLite disimpan di disk server persisten.

## Jalankan lokal
1. Gunakan Node.js 20+.
2. `npm install`
3. Salin `.env.example` menjadi `.env`.
4. Isi ADMIN_PASSWORD (minimal 12 karakter), JWT_SECRET (acak minimal 32 karakter), serta konfigurasi usaha.
5. `npm start`
6. Buka `http://localhost:3000`.

## Deploy online
Deploy sebagai Node web service pada hosting yang mendukung Node.js dan persistent disk (contoh: Render atau Railway).
- Build/install command: `npm install`
- Start command: `npm start`
- Tambahkan persistent disk dan arahkan `DB_FILE` ke path mount disk (contoh Render: `/var/data/copy-laundry.db`).
- Set environment variables dari `.env.example` di dashboard hosting; jangan unggah `.env` ke Git.
- Gunakan HTTPS.
- Setelah deploy, buka URL dari HP admin dan karyawan.
- Login admin memakai ADMIN_USERNAME dan ADMIN_PASSWORD.
- Admin buka tab Kelola pengguna untuk membuat akun masing-masing karyawan.
- Tambahkan website ke layar utama Chrome Android: menu ⋮ > Tambahkan ke layar utama / Install app.

## WhatsApp Business
Tidak memakai WhatsApp API. Tombol WhatsApp memakai link `wa.me` dengan pesan yang sudah disiapkan. Android akan membuka WhatsApp atau menampilkan pilihan aplikasi; pilih WhatsApp Business jika tersedia. Petugas memeriksa pesan lalu menekan Kirim.

## Penting sebelum operasional
- Ganti password admin awal dan JWT_SECRET.
- Backup database secara berkala.
- Gunakan akun berbeda untuk setiap karyawan, jangan berbagi password.
- SQLite cocok untuk satu server kecil/menengah; jika skala transaksi dan akses tinggi, pertimbangkan PostgreSQL.
- Sinkronisasi daftar otomatis 10 detik, bukan live push instan.
- Hosting belum dibuat atau dipublikasikan; file ZIP ini adalah source code aplikasi.
'''
for path,content in {
 "server.js":server,"package.json":json.dumps(package,indent=2),
 ".env.example":env,"README.md":readme,
 "public/index.html":html,"public/manifest.json":json.dumps(manifest,indent=2),
 "public/sw.js":sw
}.items():
    (base/path).write_text(content,encoding="utf-8")

zip_path=Path("/mnt/data/copy-laundry-multi-hp.zip")
with zipfile.ZipFile(zip_path,"w",zipfile.ZIP_DEFLATED) as z:
    for f in base.rglob("*"):
        if f.is_file(): z.write(f,f.relative_to(base))
print(f"Created {zip_path} ({zip_path.stat().st_size:,} bytes)")
