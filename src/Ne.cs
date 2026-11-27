// Ne.cs — NetEase Cloud Music (网易云音乐): link -> song id -> audio url -> file.
// Step 1: eapi request signing + /api/song/enhance/player/url/v1 (audio url) + liveness check of that url.
// Steps 2-4 add Ne.Parse/Ne.List (playlists, albums), QR login and Ne.Download (file into Music\<n>\).
//
// Signing is eapi, the same scheme the desktop client uses. Reference: HyPlayer.NeteaseProvider (MIT,
// github.com/HyPlayer/HyPlayer.NeteaseProvider), file HyPlayer.NeteaseApi/Bases/EApiContractBases/EApiContractBase.cs.
// Verified 27.11.2026: response 200 and a working 320k mp3 url.
//   message = "nobody" + ApiPath + "use" + json + "md5forencrypt"
//   digest  = md5(message) as lowercase hex
//   raw     = ApiPath + "-36cd479b6b5-" + json + "-36cd479b6b5-" + digest
//   params  = AES-128-ECB(raw, "e82ckenh8dichen8") as uppercase hex
//   POST params=<hex> to interface.music.163.com/eapi/... — the response may be encrypted with the same key (ECB).
// The json must carry a "header" object (os / appver / deviceId / requestId / __csrf / MUSIC_U) or the server
// does not treat it as a client request.
//
// Without login (no MUSIC_U cookie) eapi returns more than the plain /api/ endpoint does (measured 27.11.2026):
//   fee 0/8  -> working url at 128 / 192 / 320 kbps, sr 48000
//   fee 8 + lossless/hires/jymaster -> silently downgraded to exhigh 320k mp3 (response "level", not the request)
//   fee 1 (VIP only) -> standard 128k only; higher levels downgraded to standard
//   st < 0 (no rights, e.g. 186016) -> code 404, url null
// The same track through the plain /api/ endpoint without login gave -110; through eapi it gave 200 + standard:
// eapi plus the header looks like a client. So: always trust the response "level", never the requested one.
// The url lives 20 minutes (expi 1200) and downloads without cookies; we rewrite http:// to https://.
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

// ---- eapi: sign the request, decrypt the response (client key) ----
static class Eapi
{
    static readonly byte[] Key = Encoding.ASCII.GetBytes("e82ckenh8dichen8");

    // apiPath — the plain path ("/api/song/enhance/player/url/v1"), json — request body including "header"
    public static string Params(string apiPath, string json)
    {
        string digest = Md5Hex("nobody" + apiPath + "use" + json + "md5forencrypt");
        string raw = apiPath + "-36cd479b6b5-" + json + "-36cd479b6b5-" + digest;
        using (var aes = Aes.Create())
        {
            aes.Key = Key; aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.PKCS7;
            using (var enc = aes.CreateEncryptor())
            {
                byte[] b = Encoding.UTF8.GetBytes(raw);
                return Hex(enc.TransformFinalBlock(b, 0, b.Length));
            }
        }
    }

    // response: plain JSON starts with {" ; anything else is AES-128-ECB with the same key
    public static string Body(byte[] resp)
    {
        if (resp != null && resp.Length > 1 && resp[0] == 0x7B && resp[1] == 0x22) return Encoding.UTF8.GetString(resp);
        using (var aes = Aes.Create())
        {
            aes.Key = Key; aes.Mode = CipherMode.ECB; aes.Padding = PaddingMode.PKCS7;
            using (var dec = aes.CreateDecryptor()) return Encoding.UTF8.GetString(dec.TransformFinalBlock(resp, 0, resp.Length));
        }
    }

    static string Md5Hex(string s)
    {
        using (var m = MD5.Create()) return Hex(m.ComputeHash(Encoding.UTF8.GetBytes(s))).ToLowerInvariant();
    }
    static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }
}

// ---- NetEase: requests, audio url, liveness check ----
static class Ne
{
    const string UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
    const string Host = "https://interface.music.163.com";
    const string ApiUrl = "/api/song/enhance/player/url/v1";
    // highest first: without login the server walks down to what the account allows
    public static readonly string[] Levels = { "jymaster", "hires", "lossless", "exhigh", "higher", "standard" };
    public const string LevelDefault = "exhigh";

    static Dictionary<string, string> store;
    static readonly object Lock = new object();

    // ---- login store: data\ne.json (deviceId is generated here; MUSIC_U / __csrf are written in step 4) ----
    static string FilePath { get { return Path.Combine(App.DataDir, "ne.json"); } }

    static Dictionary<string, string> Store()
    {
        lock (Lock)
        {
            if (store == null)
            {
                try { store = App.ReadJson<Dictionary<string, string>>(FilePath) ?? new Dictionary<string, string>(); }
                catch (Exception e) { App.Log("NE store: " + e.Message); store = new Dictionary<string, string>(); }
            }
            string id;
            if (!store.TryGetValue("deviceId", out id) || string.IsNullOrEmpty(id))
            {
                store["deviceId"] = Guid.NewGuid().ToString().ToUpperInvariant();
                Save();
            }
            return store;
        }
    }
    static void Save()
    {
        try { App.WriteJson(FilePath, store); }
        catch (Exception e) { App.Log("NE save: " + e.Message); }
    }
    // logged in when MUSIC_U is present (MUSIC_A would be the anonymous token); step 4 writes these
    public static bool LoggedIn { get { string v; return Store().TryGetValue("MUSIC_U", out v) && !string.IsNullOrEmpty(v); } }
    static string Get(Dictionary<string, string> d, string k) { string v; return d.TryGetValue(k, out v) ? v : null; }

    // ---- one request: path + fields -> response JSON ----
    public static Dictionary<string, object> Call(string apiPath, Dictionary<string, object> body)
    {
        var st = Store();
        string csrf = Get(st, "__csrf"), musicU = Get(st, "MUSIC_U");
        var hdr = new Dictionary<string, object> {
            { "osver", "Microsoft-Windows-10-Professional-build-19045-64bit" },
            { "deviceId", st["deviceId"] },
            { "appver", "8.10.10" }, { "versioncode", "140" }, { "mobilename", "" },
            { "buildver", Unix().ToString() }, { "resolution", "1920x1080" },
            { "os", "pc" }, { "channel", "netease" },
            { "requestId", Ms().ToString() + "_" + new Random().Next(0, 10000).ToString("0000") } };
        if (csrf != null) hdr["__csrf"] = csrf;
        if (musicU != null) hdr["MUSIC_U"] = musicU;
        body["header"] = hdr;
        string json = App.Json.Serialize(body);
        string form = "params=" + Uri.EscapeDataString(Eapi.Params(apiPath, json));
        string url = Host + apiPath.Replace("/api/", "/eapi/");
        var cookie = new StringBuilder("os=pc; appver=8.10.10; osver=Microsoft-Windows-10; channel=netease; versioncode=140; deviceId=" + st["deviceId"]);
        if (csrf != null) cookie.Append("; __csrf=" + csrf);
        if (musicU != null) cookie.Append("; MUSIC_U=" + musicU);

        for (int attempt = 0; ; attempt++)
        {
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;   // no app.config in the exe: .NET 4.8 defaults to old TLS
                var rq = (HttpWebRequest)WebRequest.Create(url);
                rq.Method = "POST"; rq.ContentType = "application/x-www-form-urlencoded";
                rq.UserAgent = UA; rq.Timeout = 15000; rq.ReadWriteTimeout = 15000;
                rq.Referer = "https://music.163.com/";
                rq.Headers["Cookie"] = cookie.ToString();
                rq.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
                byte[] b = Encoding.UTF8.GetBytes(form);
                rq.ContentLength = b.Length;
                using (var s = rq.GetRequestStream()) s.Write(b, 0, b.Length);
                using (var rs = (HttpWebResponse)rq.GetResponse())
                using (var ms = new MemoryStream())
                {
                    rs.GetResponseStream().CopyTo(ms);
                    string txt = Eapi.Body(ms.ToArray());
                    App.Log("NE " + apiPath + " -> " + (txt.Length > 300 ? txt.Substring(0, 300) + "…" : txt));
                    var d = App.Json.Deserialize<Dictionary<string, object>>(txt);
                    if (d == null) throw new UserError("neFail", "empty");
                    return d;
                }
            }
            catch (UserError) { throw; }
            catch (WebException x)
            {
                var hr = x.Response as HttpWebResponse;
                int code = hr != null ? (int)hr.StatusCode : 0;
                string resp = "";
                try { if (hr != null) using (var sr = new StreamReader(hr.GetResponseStream(), Encoding.UTF8)) resp = sr.ReadToEnd(); } catch { }
                App.Log("NE " + apiPath + " -> " + (code > 0 ? "HTTP " + code : x.Status.ToString()) + " " + resp);
                if (attempt == 0 && (code == 0 || code == 429 || code >= 500)) { Thread.Sleep(1000); continue; }
                if (code == 0) throw new UserError("neNet");
                throw new UserError("neFail", "HTTP " + code);
            }
            catch (Exception x)
            {
                App.Log("NE " + apiPath + ": " + x.GetType().Name + " " + x.Message);
                if (attempt == 0) { Thread.Sleep(500); continue; }
                throw new UserError("neNet");
            }
        }
    }

    // ---- audio url: ids ("[1,2]" or "1,2") + level; check — verify the url really serves bytes ----
    // { ok, asked, logged, items:[ { id, state:"ok|vip|gone|sign|fail", code, level, br, sr, size, md5, type,
    //                                expi, url, down (server lowered the level), trial, check } ] }
    public static Dictionary<string, object> Urls(string ids, string level, bool check)
    {
        if (string.IsNullOrWhiteSpace(ids)) throw new UserError("neLink");
        string asked = string.IsNullOrWhiteSpace(level) ? LevelDefault : level.Trim().ToLowerInvariant();
        if (!Levels.Contains(asked)) throw new UserError("neLevel", asked);
        var body = new Dictionary<string, object> { { "ids", Norm(ids) }, { "level", asked }, { "encodeType", "flac" }, { "immerseType", "c51" } };
        var d = Call(ApiUrl, body);
        object dv;
        var items = new List<object>();
        if (d.TryGetValue("data", out dv) && dv is IEnumerable)
            foreach (var x in ((IEnumerable)dv).OfType<Dictionary<string, object>>())
            {
                string url = Str(x, "url");
                int code = Int(x, "code");
                string got = Str(x, "level");
                string state = url != null ? "ok" : code == -110 ? "vip" : code == 404 ? "gone" : code == -460 ? "sign" : "fail";
                if (url != null) url = url.Replace("http://", "https://");
                var it = new Dictionary<string, object> {
                    { "id", Id(x) }, { "state", state }, { "code", code },
                    { "level", got }, { "br", Int(x, "br") }, { "sr", Int(x, "sr") }, { "size", Long(x, "size") },
                    { "md5", Str(x, "md5") }, { "type", Str(x, "type") }, { "expi", Int(x, "expi") },
                    { "gain", Num(x, "gain") }, { "peak", Num(x, "peak") }, { "url", url },
                    { "down", url != null && got != null && got != asked }, { "trial", x.ContainsKey("freeTrialInfo") && x["freeTrialInfo"] != null } };
                if (url != null && check) it["check"] = Check(url);
                items.Add(it);
                App.Log("NE url " + Id(x) + " asked " + asked + " -> " + (url != null ? got + " " + Int(x, "br") + " bps " + Str(x, "type") : code + " " + state));
            }
        return new Dictionary<string, object> { { "ok", items.Count > 0 }, { "asked", asked }, { "logged", LoggedIn }, { "items", items } };
    }

    // is the url alive: Range 0-1, no cookies (measured: 206, audio/mpeg, total = size)
    // only NetEase's own CDN is fetched: a tampered response must not turn the program into an open proxy
    static bool Cdn(string url)
    {
        Uri u;
        if (url == null || !Uri.TryCreate(url, UriKind.Absolute, out u)) return false;
        string h = u.Host.ToLowerInvariant();
        return u.Scheme == "https" && (h == "music.126.net" || h.EndsWith(".music.126.net"));
    }
    static Dictionary<string, object> Check(string url)
    {
        if (!Cdn(url)) { App.Log("NE check: not a CDN host " + url); return new Dictionary<string, object> { { "status", 0 }, { "error", "host" } }; }
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var rq = (HttpWebRequest)WebRequest.Create(url);
            rq.Method = "GET"; rq.UserAgent = UA; rq.Timeout = 15000; rq.ReadWriteTimeout = 15000;
            rq.Referer = "https://music.163.com/";
            rq.AddRange(0, 1);
            using (var rs = (HttpWebResponse)rq.GetResponse())
            using (var ms = new MemoryStream())
            {
                rs.GetResponseStream().CopyTo(ms);
                return new Dictionary<string, object> {
                    { "status", (int)rs.StatusCode }, { "type", rs.ContentType },
                    { "range", rs.Headers["Content-Range"] }, { "bytes", ms.Length },
                    { "first", ms.Length > 0 ? ms.ToArray()[0].ToString("X2") : "" } };   // ID3 = "49"
            }
        }
        catch (Exception e) { App.Log("NE check " + url + ": " + e.Message); return new Dictionary<string, object> { { "status", 0 }, { "error", e.Message } }; }
    }

    // ---- share link / share text -> song id. Step 2 turns this into Parse() with playlists and albums ----
    public static string SongId(string input)
    {
        input = (input ?? "").Trim();
        if (input.Length == 0 || input.Length > 500) throw new UserError("neLink");
        if (Regex.IsMatch(input, @"^\d{5,}$")) return input;                            // a bare number is a song id
        // a link: NetEase hosts only, otherwise "song?id=" inside a foreign url would be taken for our song
        var host = Regex.Match(input, @"https?://([^/?#\s]+)", RegexOptions.IgnoreCase);
        if (host.Success)
        {
            string h = host.Groups[1].Value.ToLowerInvariant();
            if (h == "163cn.tv") throw new UserError("neShort");                       // short link — step 2 (needs a redirect)
            if (!(h == "music.163.com" || h.EndsWith(".music.163.com"))) throw new UserError("neLink");
        }
        else if (input.IndexOf("music.163.com", StringComparison.OrdinalIgnoreCase) < 0) throw new UserError("neLink");
        if (Regex.IsMatch(input, @"/(playlist|album|toplist)\b|[?&](playlist|album|toplist)", RegexOptions.IgnoreCase) ||
            Regex.IsMatch(input, @"discover/toplist", RegexOptions.IgnoreCase))
            throw new UserError("neList");                                             // playlists / albums / charts — step 2
        var m = Regex.Match(input, @"song[^\d]{0,12}(\d{5,})|[?&]id=(\d{5,})", RegexOptions.IgnoreCase);
        if (m.Success) return m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value;
        throw new UserError("neLink");
    }

    // ---- helpers ----
    static string Norm(string ids)
    {
        ids = ids.Trim();
        if (ids.StartsWith("[")) return ids;
        var list = ids.Split(new[] { ',', ' ', ';' }, StringSplitOptions.RemoveEmptyEntries).Select(s => s.Trim()).Where(s => Regex.IsMatch(s, @"^\d+$")).ToList();
        if (list.Count == 0) throw new UserError("neLink");
        return "[" + string.Join(",", list) + "]";
    }
    static string Str(Dictionary<string, object> d, string k) { object v; if (!d.TryGetValue(k, out v) || v == null) return null; string s = v as string; return s; }
    // "id" comes back as a number, not a string (measured 27.11.2026)
    static string Id(Dictionary<string, object> d) { object v; if (!d.TryGetValue("id", out v) || v == null) return null; return Convert.ToString(v, System.Globalization.CultureInfo.InvariantCulture); }
    static int Int(Dictionary<string, object> d, string k)
    {
        object v; if (!d.TryGetValue(k, out v) || v == null) return 0;
        try { return Convert.ToInt32(v); } catch { return 0; }
    }
    static long Long(Dictionary<string, object> d, string k)
    {
        object v; if (!d.TryGetValue(k, out v) || v == null) return 0;
        try { return Convert.ToInt64(v); } catch { return 0; }
    }
    static double Num(Dictionary<string, object> d, string k)
    {
        object v; if (!d.TryGetValue(k, out v) || v == null) return 0;
        try { return Convert.ToDouble(v); } catch { return 0; }
    }
    static long Unix() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalSeconds; }
    static long Ms() { return (long)(DateTime.UtcNow - new DateTime(1970, 1, 1)).TotalMilliseconds; }
}
