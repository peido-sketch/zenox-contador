// Zenox · contador de usuários ativos
// Rodar: ADMIN_KEY=suasenha node server.js   (Node 16+, sem npm)
const http = require("http");
const crypto = require("crypto");

const PORT = process.env.PORT || 3000;
const ADMIN_KEY = process.env.ADMIN_KEY || "";
if (!ADMIN_KEY) {
  console.error("defina a variável ADMIN_KEY antes de ligar o servidor");
  process.exit(1);
}

const TTL_MS = 150000;          // sessão conta como ativa por 150s após o último sinal
const SID = /^[A-Za-z0-9]{16,40}$/;
const MAX_PER_IP = 30;          // limite de sessões por origem, contra inflar o contador
const SALT = crypto.randomBytes(8).toString("hex");

const sessions = new Map();     // sid -> { t, ip }  (só em memória)
const history = [];             // uma amostra por minuto, até 24h
let peak = { n: 0, t: 0 };

const ipHash = (req) => {
  const ip = String(req.headers["x-forwarded-for"] || req.socket.remoteAddress || "").split(",")[0].trim();
  return crypto.createHash("sha256").update(SALT + ip).digest("hex").slice(0, 16);
};
const prune = () => {
  const now = Date.now();
  for (const [k, v] of sessions) if (now - v.t > TTL_MS) sessions.delete(k);
};
const track = () => {
  prune();
  const n = sessions.size;
  if (n > peak.n) peak = { n, t: Date.now() };
  return n;
};
const okKey = (k) => {
  const a = Buffer.from(String(k || ""));
  const b = Buffer.from(ADMIN_KEY);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};
const send = (res, code, body, type = "application/json") => {
  res.writeHead(code, { "content-type": type, "cache-control": "no-store" });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
};

setInterval(() => {
  history.push({ t: Date.now(), n: track() });
  if (history.length > 1440) history.shift();
}, 60000);

const PANEL = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Zenox · usuários ativos</title>
<style>
:root{color-scheme:dark;--bg:#16161a;--card:#202024;--line:#34343a;--text:#ececf0;--dim:#8a8a94;--acc:#4687dc;--ok:#50dc6e;--bad:#eb4646}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--text);font:15px system-ui,-apple-system,Segoe UI,sans-serif}
.card{width:min(560px,94vw);background:var(--card);border:1px solid var(--line);border-radius:14px;padding:22px}
.top{display:flex;align-items:center;justify-content:space-between;color:var(--dim);font-size:13px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--dim);margin-right:8px}
.dot.ok{background:var(--ok)}.dot.bad{background:var(--bad)}
.big{font-size:84px;font-weight:600;line-height:1;margin:18px 0 4px}
.sub{color:var(--dim);font-size:13px}
.row{display:flex;gap:10px;margin:18px 0 10px}
.stat{flex:1;background:#18181c;border:1px solid var(--line);border-radius:10px;padding:10px 12px}
.stat b{display:block;font-size:20px;font-weight:600}.stat span{color:var(--dim);font-size:12px}
.tabs{display:flex;gap:8px;margin:6px 0 8px}
.tabs button{background:#18181c;border:1px solid var(--line);color:var(--dim);border-radius:16px;padding:5px 14px;cursor:pointer;font:inherit;font-size:13px}
.tabs button.on{color:var(--text);border-color:#646470;background:#323238}
canvas{width:100%;height:150px;display:block}
input{width:100%;padding:11px 12px;border-radius:8px;border:1px solid var(--line);background:#18181c;color:var(--text);font:inherit;margin:12px 0}
button.go{width:100%;padding:11px;border:0;border-radius:8px;background:var(--acc);color:#fff;font:inherit;cursor:pointer}
.err{color:var(--bad);font-size:13px;min-height:18px}
.hide{display:none}
</style></head><body><div class="card">
<div id="login" class="hide"><h3 style="margin:0">Zenox · painel</h3><p class="sub">Digite a chave de admin.</p><input id="k" type="password" placeholder="ADMIN_KEY"><button class="go" id="enter">Entrar</button><div class="err" id="err"></div></div>
<div id="main" class="hide">
<div class="top"><span><i class="dot" id="dot"></i>usuários ativos agora</span><span id="upd">—</span></div>
<div class="big" id="n">0</div>
<div class="sub">conta quem mandou sinal nos últimos <span id="ttl">150</span>s</div>
<div class="row"><div class="stat"><b id="peak">0</b><span>pico desde que o servidor ligou</span></div><div class="stat"><b id="avg">0</b><span>média no período</span></div></div>
<div class="tabs"><button data-r="60" class="on">1h</button><button data-r="360">6h</button><button data-r="1440">24h</button></div>
<canvas id="c"></canvas>
</div></div>
<script>
var $=function(i){return document.getElementById(i)};
var key=localStorage.getItem("zk")||"",range=60,hist=[];
function show(w){$("login").className=w==="login"?"":"hide";$("main").className=w==="main"?"":"hide"}
function draw(){
  var c=$("c"),dpr=window.devicePixelRatio||1,w=c.clientWidth,h=c.clientHeight;
  c.width=w*dpr;c.height=h*dpr;
  var g=c.getContext("2d");g.scale(dpr,dpr);g.clearRect(0,0,w,h);
  var d=hist.slice(-range);
  if(d.length<2){g.fillStyle="#8a8a94";g.font="13px system-ui";g.fillText("coletando dados...",8,20);return}
  var max=Math.max.apply(null,d.map(function(p){return p.n}).concat([1]));
  var x=function(i){return 4+i*(w-8)/(d.length-1)};
  var y=function(v){return h-6-v*(h-14)/max};
  g.beginPath();
  d.forEach(function(p,i){if(i){g.lineTo(x(i),y(p.n))}else{g.moveTo(x(i),y(p.n))}});
  g.strokeStyle="#4687dc";g.lineWidth=2;g.stroke();
  g.lineTo(x(d.length-1),h);g.lineTo(x(0),h);g.closePath();
  g.fillStyle="rgba(70,135,220,.15)";g.fill();
  var sum=0;d.forEach(function(p){sum+=p.n});
  $("avg").textContent=(sum/d.length).toFixed(1);
}
function load(){
  if(!key){show("login");return}
  fetch("/count",{headers:{"x-admin-key":key}}).then(function(r){
    if(r.status===401){localStorage.removeItem("zk");key="";show("login");$("err").textContent="chave incorreta";return null}
    return r.json();
  }).then(function(d){
    if(!d)return;
    show("main");
    $("n").textContent=d.active;$("peak").textContent=d.peak.n;$("ttl").textContent=d.ttl;
    hist=d.history.concat([{t:Date.now(),n:d.active}]);
    $("dot").className="dot ok";$("upd").textContent=new Date().toLocaleTimeString();
    draw();
  }).catch(function(){$("dot").className="dot bad"});
}
$("enter").onclick=function(){key=$("k").value.trim();localStorage.setItem("zk",key);$("err").textContent="";load()};
$("k").onkeydown=function(e){if(e.key==="Enter")$("enter").onclick()};
document.querySelectorAll(".tabs button").forEach(function(b){
  b.onclick=function(){
    range=+b.dataset.r;
    document.querySelectorAll(".tabs button").forEach(function(x){x.className=""});
    b.className="on";draw();
  };
});
window.onresize=draw;load();setInterval(load,5000);
</script></body></html>`;

http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");

  if (req.method === "POST" && (url.pathname === "/ping" || url.pathname === "/bye")) {
    let raw = "";
    req.on("data", (c) => {
      raw += c;
      if (raw.length > 512) req.destroy();
    });
    req.on("end", () => {
      let sid;
      try { sid = JSON.parse(raw).sid; } catch { return send(res, 400, { ok: false }); }
      if (typeof sid !== "string" || !SID.test(sid)) return send(res, 400, { ok: false });
      if (url.pathname === "/bye") {
        sessions.delete(sid);
        return send(res, 200, { ok: true });
      }
      const ip = ipHash(req);
      if (!sessions.has(sid)) {
        let same = 0;
        for (const v of sessions.values()) if (v.ip === ip) same++;
        if (same >= MAX_PER_IP) return send(res, 429, { ok: false });
      }
      sessions.set(sid, { t: Date.now(), ip });
      track();
      send(res, 200, { ok: true });
    });
    return;
  }

  if (url.pathname === "/count") {
    if (!okKey(req.headers["x-admin-key"])) return send(res, 401, { error: "unauthorized" });
    return send(res, 200, { active: track(), peak, history, ttl: TTL_MS / 1000 });
  }
  if (url.pathname === "/health") return send(res, 200, "ok", "text/plain");
  if (url.pathname === "/" || url.pathname === "/panel") return send(res, 200, PANEL, "text/html; charset=utf-8");
  send(res, 404, "not found", "text/plain");
}).listen(PORT, () => console.log("zenox contador na porta " + PORT));
