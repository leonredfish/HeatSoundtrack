// Ne.cs — NetEase Cloud Music (网易云音乐): link -> song id -> audio url -> file.
// Step 1: eapi request signing + /api/song/enhance/player/url/v1 (audio url) + liveness check of that url.
// Step 2: Parse (short links, playlists, albums) + List (a whole playlist with per-song download state).
// Steps 3-4 add Ne.Download (a file into Music\<n>\) and QR login with the high quality levels.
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
//
// Endpoints used (cross-checked with the same reference):
//   /api/song/enhance/player/url/v1  ids, level, encodeType=flac, immerseType=c51
//   /api/v3/song/detail              c=[{"id":"…"}]  -> songs[] + privileges[]
//   /api/v6/playlist/detail          id, n, s        -> playlist{name, coverImgUrl, creator, trackCount, trackIds[]}
//   /api/v1/album/<id>                               -> album{name, picUrl, artist} + songs[]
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
    internal static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }   // also used by Ne.Save for the file md5
}

// ---- NetEase: requests, song list, audio url ----
static class Ne
{
    const string UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";
    const string Host = "https://interface.music.163.com";
    const string ApiUrl = "/api/song/enhance/player/url/v1";
    // highest first: without login the server walks down to what the account allows
    public static readonly string[] Levels = { "jymaster", "hires", "lossless", "exhigh", "higher", "standard" };
    // /api/v3/song/detail: 500 ids per request works, 1000 comes back empty (measured 27.11.2026)
    const int Batch = 500;
    // more rows than this in one answer would choke the window; playlists up to 11000 songs exist
    const int MaxRows = 2000;

    static Dictionary<string, string> store;
    static readonly object Lock = new object();
    static readonly object Busy = new object();   // one download at a time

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

    // NetEase answers a successful sign-in with Set-Cookie; MUSIC_U / __csrf / MUSIC_A are the only ones we keep.
    // The values are never logged -- only which names arrived.
    static void SaveSetCookies(WebHeaderCollection h)
    {
        if (h == null) return;
        string[] lines = h.GetValues("Set-Cookie");
        if (lines == null || lines.Length == 0) return;
        var st = Store();
        var got = new List<string>();
        foreach (string raw in lines)
        {
            if (string.IsNullOrEmpty(raw)) continue;
            string first = raw.Split(';')[0];
            int eq = first.IndexOf('=');
            if (eq <= 0) continue;
            string k = first.Substring(0, eq).Trim(), v = first.Substring(eq + 1).Trim().Trim('"');
            if (k != "MUSIC_U" && k != "MUSIC_A" && k != "__csrf") continue;
            if (v.Length == 0) continue;
            string old; if (st.TryGetValue(k, out old) && old == v) continue;
            st[k] = v; got.Add(k);
        }
        if (got.Count == 0) return;
        Save();
        account = null;
        App.Log("NE cookies from the answer: " + string.Join(", ", got.ToArray()));
    }
    // logged in when MUSIC_U is present (MUSIC_A would be the anonymous token); step 4 writes these
    public static bool LoggedIn
    {
        get
        {
            string v;
            return (Store().TryGetValue("MUSIC_U", out v) && !string.IsNullOrEmpty(v))
                || (Store().TryGetValue("MUSIC_A", out v) && !string.IsNullOrEmpty(v));
        }
    }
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
                    SaveSetCookies(rs.Headers);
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

    // ---- login: paste the cookie of your own account (data\ne.json) ----
    // MUSIC_U is a login token, so the file stays local: it is never logged and never leaves the machine.
    // Accepted input: "MUSIC_U=…; __csrf=…", a whole Cookie header, or just the MUSIC_U value.
    public static Dictionary<string, object> Login(string text)
    {
        text = (text ?? "").Trim();
        if (text.Length < 20) throw new UserError("neCookie");
        var st = Store();
        var found = new Dictionary<string, string>();
        foreach (string part in text.Split(new[] { ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries))
        {
            string p = part.Trim();
            if (p.StartsWith("Cookie:", StringComparison.OrdinalIgnoreCase)) p = p.Substring(7).Trim();
            int eq = p.IndexOf('=');
            if (eq <= 0) continue;
            string k = p.Substring(0, eq).Trim(), v = p.Substring(eq + 1).Trim().Trim('"');
            if (k == "MUSIC_U" || k == "__csrf" || k == "MUSIC_A") found[k] = v;
        }
        if (!found.ContainsKey("MUSIC_U") && !found.ContainsKey("MUSIC_A"))
        {
            string bare = text.Split(new[] { ' ', '\t' })[0].Trim();      // just the token
            if (Regex.IsMatch(bare, @"^[0-9A-Za-z_\-\.]{40,}$")) found["MUSIC_U"] = bare;
        }
        if (!found.ContainsKey("MUSIC_U") && !found.ContainsKey("MUSIC_A")) throw new UserError("neCookie");

        var old = new Dictionary<string, string>(st);                     // to roll back if the account call fails
        foreach (var kv in found) st[kv.Key] = kv.Value;
        Save();
        account = null;
        var acc = Account();
        if (!(bool)acc["logged"])
        {
            store = old; Save(); account = null;
            throw new UserError("neCookie");
        }
        App.Log("NE login: " + acc["nickname"]);
        return acc;
    }

    public static void Logout()
    {
        var st = Store();
        st.Remove("MUSIC_U"); st.Remove("MUSIC_A"); st.Remove("__csrf");
        Save();
        account = null;
        App.Log("NE logout");
    }

    // who is logged in: /api/nuser/account/get, cached for a minute (the window asks on every open)
    static Dictionary<string, object> account; static DateTime accountAt;
    public static Dictionary<string, object> Account()
    {
        if (account != null && (DateTime.UtcNow - accountAt).TotalSeconds < 60) return account;
        account = new Dictionary<string, object> { { "logged", false } };
        if (LoggedIn)
        {
            try
            {
                var d = Call("/api/nuser/account/get", new Dictionary<string, object>());
                var p = One(d, "profile");
                if (p != null)
                {
                    object uid, vip;
                    p.TryGetValue("userId", out uid);
                    p.TryGetValue("vipType", out vip);
                    account = new Dictionary<string, object> {
                        { "logged", true }, { "nickname", Str(p, "nickname") ?? "" },
                        { "vip", vip != null ? Convert.ToInt32(vip) : 0 },
                        { "userId", uid != null ? Convert.ToString(uid, System.Globalization.CultureInfo.InvariantCulture) : null } };
                }
            }
            catch (Exception e) { App.Log("NE account: " + e.Message); }
        }
        accountAt = DateTime.UtcNow;
        return account;
    }

    // ---- sign-in by QR code: a key, then polling until the phone confirms ----
    // { key, url } — the url is what the QR shows; the phone app opens it and confirms
    public static Dictionary<string, object> QrNew()
    {
        var d = Call("/api/login/qrcode/unikey", new Dictionary<string, object> { { "type", "3" } });
        string key = Str(d, "unikey");
        if (key == null)
        {
            App.Log("NE qr: no unikey, code " + Int(d, "code"));
            throw new UserError("neQr", "code " + Int(d, "code"));
        }
        return new Dictionary<string, object> { { "key", key }, { "url", "https://music.163.com/login?codekey=" + key }, { "logged", LoggedIn } };
    }

    // 800 expired / 801 waiting / 802 scanned, waiting for the phone / 803 done (the cookies came with Set-Cookie)
    public static Dictionary<string, object> QrPoll(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) throw new UserError("neQr", "no key");
        var d = Call("/api/login/qrcode/client/login", new Dictionary<string, object> { { "key", key }, { "type", 3 } });
        int code = Int(d, "code");
        var res = new Dictionary<string, object> { { "code", code } };
        if (code == 803)
        {
            account = null;
            var acc = Account();
            res["logged"] = acc.ContainsKey("logged") && (bool)acc["logged"];
            res["nickname"] = acc.ContainsKey("nickname") ? acc["nickname"] : "";
            App.Log("NE qr: signed in as " + (acc.ContainsKey("nickname") ? acc["nickname"] : "?"));
        }
        return res;
    }

    // ---- quality: what to ask for (the server lowers it to what the account allows) ----
    const string LevelFallback = "lossless";
    public static string Level
    {
        get { string v; return Store().TryGetValue("level", out v) && Levels.Contains(v) ? v : LevelFallback; }
    }
    public static void SetLevel(string l)
    {
        l = (l ?? "").Trim().ToLowerInvariant();
        if (!Levels.Contains(l)) throw new UserError("neLevel", l);
        Store()["level"] = l;
        Save();
        App.Log("NE level -> " + l);
    }

    // ---- share link / share text -> kind ("song" | "playlist" | "album") + id ----
    public static string Parse(string input, out string kind)
    {
        kind = null;
        input = (input ?? "").Trim();
        if (input.Length == 0 || input.Length > 500) throw new UserError("neLink");
        if (Regex.IsMatch(input, @"^\d{5,}$")) { kind = "song"; return input; }         // a bare number is a song id
        var host = Regex.Match(input, @"https?://([^/?#\s]+)", RegexOptions.IgnoreCase);
        if (!host.Success)
        {
            if (input.IndexOf("music.163.com", StringComparison.OrdinalIgnoreCase) < 0) throw new UserError("neLink");
        }
        else
        {
            string h = host.Groups[1].Value.ToLowerInvariant();
            if (h == "163cn.tv")                                                        // short link: follow to the real address
            {
                input = Resolve(input);
                var h2 = Regex.Match(input, @"https?://([^/?#\s]+)", RegexOptions.IgnoreCase);
                if (h2.Success) h = h2.Groups[1].Value.ToLowerInvariant();
            }
            // NetEase hosts only: otherwise "song?id=" inside a foreign url would be taken for our song
            if (!(h == "music.163.com" || h.EndsWith(".music.163.com"))) throw new UserError("neLink");
        }
        if (Regex.IsMatch(input, @"/(playlist|toplist)\b|[?&]playlist=|\bdiscover/toplist", RegexOptions.IgnoreCase)) kind = "playlist";
        else if (Regex.IsMatch(input, @"/album\b|[?&]album=", RegexOptions.IgnoreCase)) kind = "album";
        else kind = "song";
        var m = Regex.Match(input, @"[?&]id=(\d{5,})", RegexOptions.IgnoreCase);
        if (!m.Success) m = Regex.Match(input, @"/(?:song|playlist|album|toplist)/(\d{5,})", RegexOptions.IgnoreCase);
        if (!m.Success) m = Regex.Match(input, @"song[^\d]{0,12}(\d{5,})", RegexOptions.IgnoreCase);
        if (!m.Success) throw new UserError("neLink");
        return m.Groups[1].Value;
    }

    // follow up to 3 redirects (163cn.tv); returns the last address, or the original one if there was none
    static string Resolve(string url)
    {
        for (int hop = 0; hop < 3; hop++)
        {
            string next = null;
            try
            {
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
                var rq = (HttpWebRequest)WebRequest.Create(url);
                rq.Method = "GET"; rq.AllowAutoRedirect = false;
                rq.UserAgent = UA; rq.Timeout = 10000; rq.ReadWriteTimeout = 10000;
                using (var rs = (HttpWebResponse)rq.GetResponse()) next = rs.Headers["Location"];
            }
            catch (WebException x)
            {
                var hr = x.Response as HttpWebResponse;
                next = hr != null ? hr.Headers["Location"] : null;
                if (next == null) { App.Log("NE resolve " + url + ": " + x.Message); break; }
            }
            if (string.IsNullOrEmpty(next)) break;
            if (next.StartsWith("/")) { var u = new Uri(url); next = u.Scheme + "://" + u.Host + next; }
            App.Log("NE resolve " + url + " -> " + next);
            url = next;
            if (url.IndexOf("music.163.com", StringComparison.OrdinalIgnoreCase) >= 0) break;
        }
        return url;
    }

    // song id only (the /api/ne/url route); playlists and albums go through Ne.List
    public static string SongId(string input)
    {
        string kind;
        string id = Parse(input, out kind);
        if (kind != "song") throw new UserError("neNotSong", kind);
        return id;
    }

    // what a link resolves to: title, author, cover and the song ids
    class Meta
    {
        public string Title = "", By = "", Pic = "";
        public List<string> Ids = new List<string>();
    }

    // playlist / album / song -> meta + ids, or null when the id is not that kind of thing
    static Meta Fetch(string kind, string id)
    {
        var m = new Meta();
        if (kind == "album")
        {
            var d = Call("/api/v1/album/" + id, new Dictionary<string, object>());
            var a = One(d, "album");
            if (a == null) return null;
            m.Title = Str(a, "name") ?? "";
            m.Pic = Str(a, "picUrl") ?? "";
            var ar = One(a, "artist");
            m.By = ar != null ? (Str(ar, "name") ?? "") : "";
            foreach (var s in Each(d, "songs")) m.Ids.Add(Id(s));
        }
        else if (kind == "playlist")
        {
            var d = Call("/api/v6/playlist/detail", new Dictionary<string, object> { { "id", id }, { "n", 0 }, { "s", 0 } });
            var p = One(d, "playlist");
            if (p == null) return null;
            m.Title = Str(p, "name") ?? "";
            m.Pic = Str(p, "coverImgUrl") ?? "";
            var cr = One(p, "creator");
            m.By = cr != null ? (Str(cr, "nickname") ?? "") : "";
            // trackIds holds every song (measured: 1060 and 1239 for big playlists); tracks is empty at n=0
            foreach (var t in Each(p, "trackIds")) m.Ids.Add(Id(t));
            if (m.Ids.Count == 0) foreach (var t in Each(p, "tracks")) m.Ids.Add(Id(t));
        }
        else
        {
            var c = new StringBuilder("[{\"id\":\"").Append(id).Append("\"}]");
            var d = Call("/api/v3/song/detail", new Dictionary<string, object> { { "c", c.ToString() } });
            var s = Each(d, "songs").FirstOrDefault();
            if (s == null) return null;                          // not a song at all (a missing id comes back only in privileges)
            var it = Row(id, s, Each(d, "privileges").FirstOrDefault());
            m.Title = (string)it["title"];
            m.By = (string)it["artist"];
            m.Pic = (string)it["pic"];
            m.Ids.Add(id);
        }
        return m.Ids.Count == 0 ? null : m;
    }

    // ---- playlist / album / song -> rows: what can be downloaded and at what bitrate ----
    // { kind, id, title, by, pic, total, logged, cut, free,
    //   items:[ { ref:"ne:<id>", id, state:"ok|vip|gone", title, artist, album, dur, fee, st, pl, maxbr, fl, dl, pic } ] }
    public static Dictionary<string, object> List(string input)
    {
        string kind;
        string id = Parse(input, out kind);
        var m = Fetch(kind, id);
        if (m == null && kind == "song")                       // a bare number may also be a playlist id
        {
            App.Log("NE list: " + id + " is not a song, trying it as a playlist");
            m = Fetch("playlist", id);
            if (m != null) kind = "playlist";
        }
        if (m == null) throw new UserError("neGone");
        int total = m.Ids.Count;
        if (m.Ids.Count > MaxRows) m.Ids = m.Ids.GetRange(0, MaxRows);
        var items = Detail(m.Ids);
        long free = -1;
        try { free = new DriveInfo(Path.GetPathRoot(Path.GetFullPath(App.Root))).AvailableFreeSpace; } catch { }
        int ok = 0;
        foreach (var r in items) if ((string)r["state"] == "ok") ok++;
        App.Log("NE list " + kind + " " + id + " «" + m.Title + "»: " + total + " songs, can download " + ok + " of " + items.Count);
        return new Dictionary<string, object> {
            { "kind", kind }, { "id", id }, { "title", m.Title }, { "by", m.By }, { "pic", m.Pic },
            { "total", total }, { "logged", LoggedIn }, { "items", items },
            { "cut", total > items.Count }, { "free", free } };
    }

    // ids -> rows, Batch per request. The answer also carries privileges: st<0 = no rights, pl = playable bitrate.
    // A deleted id comes back only in privileges (st -200) -- that is why the merge walks the request, not the answer.
    static List<Dictionary<string, object>> Detail(List<string> ids)
    {
        var rows = new List<Dictionary<string, object>>();
        var have = Yt.Have();                      // already in the program: song.json of the Music folders, key "ne:<id>"
        for (int from = 0; from < ids.Count; from += Batch)
        {
            var part = ids.GetRange(from, Math.Min(Batch, ids.Count - from));
            var c = new StringBuilder("[");
            for (int i = 0; i < part.Count; i++)
            {
                if (i > 0) c.Append(',');
                c.Append("{\"id\":\"").Append(part[i]).Append("\"}");
            }
            c.Append(']');
            var d = Call("/api/v3/song/detail", new Dictionary<string, object> { { "c", c.ToString() } });
            var songs = new Dictionary<string, Dictionary<string, object>>();
            foreach (var s in Each(d, "songs")) songs[Id(s)] = s;
            var privs = new Dictionary<string, Dictionary<string, object>>();
            foreach (var p in Each(d, "privileges")) privs[Id(p)] = p;
            foreach (string id in part)
            {
                Dictionary<string, object> s, p;
                songs.TryGetValue(id, out s);
                privs.TryGetValue(id, out p);
                var row = Row(id, s, p);
                row["have"] = have.Contains("ne:" + id);
                rows.Add(row);
            }
            if (from + Batch < ids.Count) Thread.Sleep(300);   // no burst of requests
        }
        return rows;
    }

    static Dictionary<string, object> Row(string id, Dictionary<string, object> s, Dictionary<string, object> p)
    {
        int st = p != null ? Int(p, "st") : s != null ? Int(s, "st") : -200;
        int pl = p != null ? Int(p, "pl") : 0;
        var ar = new List<string>();
        if (s != null)
        {
            object a;
            if (s.TryGetValue("ar", out a) || s.TryGetValue("artists", out a))
                if (a is IEnumerable)
                    foreach (var x in ((IEnumerable)a).OfType<Dictionary<string, object>>())
                    {
                        string n = Str(x, "name");
                        if (n != null) ar.Add(n);
                    }
        }
        var al = s != null ? (One(s, "al") ?? One(s, "album")) : null;
        double dt = s != null ? Num(s, "dt") : 0;
        string state = st < 0 ? "gone" : pl <= 0 ? "vip" : "ok";
        return new Dictionary<string, object> {
            { "ref", "ne:" + id }, { "id", id }, { "state", state },
            { "title", s != null ? (Str(s, "name") ?? "") : "" },
            { "artist", string.Join(", ", ar.ToArray()) },
            { "album", al != null ? (Str(al, "name") ?? "") : "" },
            { "dur", Math.Round(dt / 1000.0) },
            { "fee", s != null ? Int(s, "fee") : (p != null ? Int(p, "fee") : 0) },
            { "st", st }, { "pl", pl }, { "maxbr", p != null ? Int(p, "maxbr") : 0 },
            { "fl", p != null ? Int(p, "fl") : 0 }, { "dl", p != null ? Int(p, "dl") : 0 },
            { "pic", al != null ? (Str(al, "picUrl") ?? "") : "" } };
    }

    // ---- audio url: ids ("[1,2]" or "1,2") + level; check — verify the url really serves bytes ----
    // { ok, asked, logged, items:[ { id, state:"ok|vip|gone|sign|fail", code, level, br, sr, size, md5, type,
    //                                expi, url, down (server lowered the level), trial, check } ] }
    public static Dictionary<string, object> Urls(string ids, string level, bool check)
    {
        if (string.IsNullOrWhiteSpace(ids)) throw new UserError("neLink");
        string asked = string.IsNullOrWhiteSpace(level) ? Level : level.Trim().ToLowerInvariant();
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

    // ---- download one song into Music\<n>\ ----
    // { ok, id, name, file, level, br, type, size, md5, down, cover }
    // title / artist / pic come from the list row; whatever is missing is taken from the song detail.
    public static Dictionary<string, object> Download(string id, string level, string title, string artist, string pic)
    {
        id = (id ?? "").Trim();
        if (!Regex.IsMatch(id, @"^\d{5,}$")) throw new UserError("neLink");
        if (Yt.Have().Contains("ne:" + id)) throw new UserError("neHave");
        if (!Monitor.TryEnter(Busy)) throw new UserError("busy");
        try
        {
            string want = string.IsNullOrWhiteSpace(level) ? Level : level.Trim().ToLowerInvariant();
            if (!Levels.Contains(want)) throw new UserError("neLevel", want);

            // names and the cover: from the caller, else from the song detail
            if (string.IsNullOrWhiteSpace(title) || string.IsNullOrWhiteSpace(pic))
            {
                var m = Fetch("song", id);
                if (m != null)
                {
                    if (string.IsNullOrWhiteSpace(title)) { title = m.Title; artist = m.By; }
                    if (string.IsNullOrWhiteSpace(pic)) pic = m.Pic;
                }
            }

            string tmp = Path.Combine(App.DataDir, "ne");
            try { if (Directory.Exists(tmp)) Directory.Delete(tmp, true); } catch { }
            Directory.CreateDirectory(tmp);

            Dictionary<string, object> item = null;
            string file = null, got = null;
            long len = 0;
            for (int attempt = 0; attempt < 2; attempt++)
            {
                item = Pick(id, want);                      // one url + the state of the song
                string url = (string)item["url"];
                string ext = "." + ((string)item["type"] ?? "mp3");
                file = Path.Combine(tmp, "song" + ext);
                try { got = Save(url, file, out len); }
                catch (WebException x)
                {
                    // the url lives 20 minutes: after that the CDN answers 403/404 -- take a fresh one
                    if (attempt == 0 && Expired(x)) { App.Log("NE " + id + ": url expired, taking a new one"); continue; }
                    throw new UserError("neNet", x.Message);
                }
                long size = Convert.ToInt64(item["size"]);
                string md5 = ((string)item["md5"] ?? "").ToLowerInvariant();
                if ((size <= 0 || len == size) && (md5 == "" || got == md5)) break;
                App.Log("NE " + id + ": size/md5 mismatch (" + len + "/" + size + "), taking a new url");
                if (attempt == 1) throw new UserError("neBroken", got);
            }

            // into Music the same order as Yt.Download: song.json, cover, audio last -- the scan never sees half a folder
            string name = Yt.Safe((string.IsNullOrWhiteSpace(artist) ? "" : artist + " - ") + (string.IsNullOrWhiteSpace(title) ? "song" : title));
            string dir = Music.NextDir();
            Directory.CreateDirectory(dir);
            var sj = new Dictionary<string, object> { { "ne", id } };
            if (!string.IsNullOrWhiteSpace(artist)) sj["artist"] = artist;
            if (!string.IsNullOrWhiteSpace(title)) sj["title"] = title;
            App.WriteJson(Path.Combine(dir, Music.InfoFile), sj);
            string cover = Cover(pic, dir);
            string dst = Path.Combine(dir, name + Path.GetExtension(file));
            File.Move(file, dst);
            try { Directory.Delete(tmp, true); } catch { }
            App.Log("NE -> Music\\" + Music.Rel(dst) + " (" + item["level"] + " " + item["br"] + " bps " + item["type"] + ", " + (len / 1048576) + " MB)");
            return new Dictionary<string, object> {
                { "ok", true }, { "id", id }, { "name", name }, { "file", Music.Rel(dst) },
                { "level", item["level"] }, { "br", item["br"] }, { "type", item["type"] },
                { "size", len }, { "md5", got }, { "down", item["down"] }, { "cover", cover != null } };
        }
        finally { Monitor.Exit(Busy); }
    }

    // one url for one song, with the state checked: trial / gone / vip / no url are errors for the caller
    static Dictionary<string, object> Pick(string id, string level)
    {
        var r = Urls(id, level, false);
        var list = r["items"] as IEnumerable;
        var it = list == null ? null : list.OfType<Dictionary<string, object>>().FirstOrDefault();
        if (it == null) throw new UserError("neFail", "no data");
        if (it["trial"] is bool && (bool)it["trial"]) throw new UserError("neTrial");
        string state = (string)it["state"];
        if (state == "gone") throw new UserError("neGone");
        if (state == "vip") throw new UserError("neVip");
        if (it["url"] == null) throw new UserError("neFail", "code " + it["code"]);
        return it;
    }

    // stream to a file (jymaster is 200 MB), return the md5 of what was written
    static string Save(string url, string path, out long len)
    {
        if (!Cdn(url)) throw new UserError("neFail", "host");
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        var rq = (HttpWebRequest)WebRequest.Create(url);
        rq.UserAgent = UA; rq.Timeout = 60000; rq.ReadWriteTimeout = 120000;
        rq.Referer = "https://music.163.com/";
        using (var rs = (HttpWebResponse)rq.GetResponse())
        using (var s = rs.GetResponseStream())
        using (var f = new FileStream(path, FileMode.Create, FileAccess.Write))
            s.CopyTo(f);
        len = new FileInfo(path).Length;
        using (var md5 = MD5.Create())
        using (var fs = File.OpenRead(path))
            return Eapi.Hex(md5.ComputeHash(fs)).ToLowerInvariant();
    }

    // the CDN answers 403/404/410 for an expired url
    static bool Expired(WebException x)
    {
        var hr = x.Response as HttpWebResponse;
        int code = hr != null ? (int)hr.StatusCode : 0;
        return code == 403 || code == 404 || code == 410;
    }

    // cover art next to the song (the window redraws it to 256x256 on import)
    static string Cover(string pic, string dir)
    {
        if (string.IsNullOrWhiteSpace(pic)) return null;
        pic = pic.Replace("http://", "https://");
        int q = pic.IndexOf('?');                       // ?param=300y300 -> take the original size
        if (q > 0) pic = pic.Substring(0, q);
        string ext = Path.GetExtension(pic).ToLowerInvariant();
        if (ext != ".jpg" && ext != ".jpeg" && ext != ".png") ext = ".jpg";
        if (!Cdn(pic)) return null;
        string path = Path.Combine(dir, "cover" + ext);
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var rq = (HttpWebRequest)WebRequest.Create(pic);
            rq.UserAgent = UA; rq.Timeout = 20000; rq.ReadWriteTimeout = 20000;
            using (var rs = (HttpWebResponse)rq.GetResponse())
            using (var s = rs.GetResponseStream())
            using (var f = new FileStream(path, FileMode.Create, FileAccess.Write))
                s.CopyTo(f);
            return path;
        }
        catch (Exception e)
        {
            App.Log("NE cover " + pic + ": " + e.Message);
            try { File.Delete(path); } catch { }
            return null;
        }
    }

    // ---- helpers ----
    // one sub-object ("playlist", "album", "creator") or null
    static Dictionary<string, object> One(Dictionary<string, object> d, string k)
    {
        object v;
        return d != null && d.TryGetValue(k, out v) ? v as Dictionary<string, object> : null;
    }
    // the list under a key ("songs", "trackIds", "privileges"); empty when the key is absent
    static IEnumerable<Dictionary<string, object>> Each(Dictionary<string, object> d, string k)
    {
        object v;
        var list = d != null && d.TryGetValue(k, out v) ? v as IEnumerable : null;
        return list == null ? new Dictionary<string, object>[0] : list.OfType<Dictionary<string, object>>();
    }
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
