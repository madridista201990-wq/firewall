using System.Net;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace SimpleFirewall;

/// <summary>Веб-интерфейс управления: http://localhost:порт/ (доступен только с этого компьютера).</summary>
public sealed class WebServer : IDisposable
{
    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping
    };

    private readonly HttpListener _listener = new();
    private readonly Func<object> _state;
    private readonly Func<string, string?> _blockIp;
    private readonly Action _clearBans;
    private Thread? _thread;

    public string Url { get; }

    public WebServer(int port, Func<object> state, Func<string, string?> blockIp, Action clearBans)
    {
        Url = $"http://localhost:{port}/";
        _listener.Prefixes.Add(Url);
        _state = state;
        _blockIp = blockIp;
        _clearBans = clearBans;
    }

    /// <summary>null при успехе, иначе текст ошибки.</summary>
    public string? Start()
    {
        try { _listener.Start(); }
        catch (Exception ex) { return ex.Message; }
        _thread = new Thread(Loop) { IsBackground = true, Name = "web" };
        _thread.Start();
        return null;
    }

    private void Loop()
    {
        while (_listener.IsListening)
        {
            HttpListenerContext ctx;
            try { ctx = _listener.GetContext(); }
            catch { break; }
            try { Handle(ctx); }
            catch { try { ctx.Response.Abort(); } catch { } }
        }
    }

    private void Handle(HttpListenerContext ctx)
    {
        var req = ctx.Request;
        var res = ctx.Response;
        string path = req.Url!.AbsolutePath;

        if (req.HttpMethod == "GET" && path == "/")
            Send(res, "text/html; charset=utf-8", Html.Page);
        else if (req.HttpMethod == "GET" && path == "/api/state")
        {
            object state = _state();
            Send(res, "application/json; charset=utf-8", JsonSerializer.Serialize(state, state.GetType(), JsonOpts));
        }
        else if (req.HttpMethod == "POST")
        {
            // защита от запросов с посторонних сайтов: такой заголовок браузер не позволит подставить чужой странице
            if (req.Headers["X-Requested-With"] != "fw") { res.StatusCode = 403; res.Close(); return; }

            if (path == "/api/block")
            {
                string? err = _blockIp(req.QueryString["ip"] ?? "");
                Send(res, "application/json; charset=utf-8", JsonSerializer.Serialize(new { ok = err == null, error = err }, JsonOpts));
            }
            else if (path == "/api/unban")
            {
                _clearBans();
                Send(res, "application/json; charset=utf-8", "{\"ok\":true}");
            }
            else { res.StatusCode = 404; res.Close(); }
        }
        else { res.StatusCode = 404; res.Close(); }
    }

    private static void Send(HttpListenerResponse res, string type, string body)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(body);
        res.ContentType = type;
        res.ContentLength64 = bytes.Length;
        res.OutputStream.Write(bytes, 0, bytes.Length);
        res.Close();
    }

    public void Dispose()
    {
        try { _listener.Stop(); _listener.Close(); } catch { }
    }
}

internal static class Html
{
    public const string Page = """
<!doctype html>
<html lang="ru">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Простой файрвол — веб-интерфейс</title>
<style>
  body{font-family:'Segoe UI',Arial,sans-serif;margin:0;background:#f3f4f6;color:#111}
  header{background:#1f2937;color:#fff;padding:14px 20px;display:flex;justify-content:space-between;align-items:center}
  main{padding:16px 20px;max-width:1200px;margin:auto}
  .cards{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:16px}
  .card{background:#fff;border-radius:8px;padding:12px 18px;min-width:130px;box-shadow:0 1px 2px #0002}
  .card b{display:block;font-size:24px}
  section{background:#fff;border-radius:8px;padding:14px 18px;margin-bottom:16px;box-shadow:0 1px 2px #0002;overflow-x:auto}
  h2{font-size:16px;margin:0 0 10px}
  table{width:100%;border-collapse:collapse;font-size:13px}
  th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e5e7eb;white-space:nowrap}
  tr.deny{background:#fde7e7}
  button,input{padding:6px 12px;font-size:14px}
  .ok{color:#7ddc8a}.bad{color:#ff8a80}.gray{color:#6b7280}
</style>
</head>
<body>
<header><b>Простой файрвол</b><span id="st">…</span></header>
<main>
  <div class="cards" id="cards"></div>
  <section>
    <h2>Быстрая блокировка IP-адреса</h2>
    <input id="ip" placeholder="например, 203.0.113.9" size="28">
    <button onclick="block()">Заблокировать</button>
    <span id="msg" class="gray"></span>
  </section>
  <section>
    <h2>Заблокированные защитой адреса <button onclick="unban()">Снять все</button></h2>
    <table><thead><tr><th>IP</th><th>Причина</th><th>Осталось, с</th></tr></thead><tbody id="bans"></tbody></table>
  </section>
  <section>
    <h2>Последние пакеты</h2>
    <table><thead><tr><th>Время</th><th>Действие</th><th>Напр.</th><th>Протокол</th><th>Источник</th><th>Назначение</th><th>Флаги</th><th>Правило</th></tr></thead><tbody id="recent"></tbody></table>
  </section>
  <section>
    <h2>Правила (<span id="pol"></span>)</h2>
    <table><thead><tr><th>Вкл.</th><th>Приоритет</th><th>Действие</th><th>Протокол</th><th>IP источника</th><th>Порт ист.</th><th>IP назначения</th><th>Порт назн.</th><th>MAC ист.</th><th>Комментарий</th></tr></thead><tbody id="rules"></tbody></table>
  </section>
</main>
<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const $ = id => document.getElementById(id);

function render(s) {
  $('st').innerHTML = s.running ? '<span class="ok">● перехват работает</span>' : '<span class="bad">● остановлен</span>';
  const t = s.stats;
  const items = [['Всего пакетов', t.total], ['Разрешено', t.allowed], ['Заблокировано', t.denied],
    ['TCP', t.tcp], ['UDP', t.udp], ['ICMP', t.icmp], ['Соединений', t.flows], ['Банов сейчас', t.bans]];
  $('cards').innerHTML = items.map(i => `<div class="card">${i[0]}<b>${i[1]}</b></div>`).join('');
  $('bans').innerHTML = s.bans.length
    ? s.bans.map(b => `<tr><td>${esc(b.ip)}</td><td>${esc(b.reason)}</td><td>${b.secondsLeft}</td></tr>`).join('')
    : '<tr><td colspan="3" class="gray">нет</td></tr>';
  $('recent').innerHTML = s.recent.map(r =>
    `<tr class="${r.action === 'DENY' ? 'deny' : ''}"><td>${esc(r.time)}</td><td>${esc(r.action)}</td><td>${esc(r.dir)}</td><td>${esc(r.proto)}</td><td>${esc(r.source)}</td><td>${esc(r.destination)}</td><td>${esc(r.flags)}</td><td>${esc(r.rule)}</td></tr>`).join('');
  $('pol').textContent = s.defaultPolicy === 'deny' ? 'по умолчанию блокировать' : 'по умолчанию разрешать';
  $('rules').innerHTML = s.rules.map(r =>
    `<tr><td>${r.enabled ? '✔' : ''}</td><td>${r.priority}</td><td>${esc(r.action)}</td><td>${esc(r.protocol)}</td><td>${esc(r.srcIp)}</td><td>${esc(r.srcPort)}</td><td>${esc(r.dstIp)}</td><td>${esc(r.dstPort)}</td><td>${esc(r.srcMac)}</td><td>${esc(r.comment)}</td></tr>`).join('');
}

async function refresh() {
  try { render(await (await fetch('/api/state')).json()); }
  catch (e) { $('st').innerHTML = '<span class="bad">нет связи с программой</span>'; }
}
async function post(url) {
  const r = await fetch(url, { method: 'POST', headers: { 'X-Requested-With': 'fw' } });
  return r.json();
}
async function block() {
  const ip = $('ip').value.trim();
  const r = await post('/api/block?ip=' + encodeURIComponent(ip));
  $('msg').textContent = r.ok ? 'Правило добавлено и применено' : (r.error || 'Ошибка');
  if (r.ok) $('ip').value = '';
  refresh();
}
async function unban() { await post('/api/unban'); refresh(); }

refresh();
setInterval(refresh, 1000);
</script>
</body>
</html>
""";
}
