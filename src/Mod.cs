// Mod.cs — what goes into the .fbmod besides the music (ported from Unbound Soundtrack): title, author, description, link, a cover
// and up to four screenshots.
//
// Frosty has had all of it since forever: ModSettings carries Icon and four screenshot slots, and
// FrostyModWriter writes them as embedded resources (Icon, Screenshot0…3); Mod Manager shows the icon
// and the four pictures in the mod's panel, each one clickable. Limits come from Frosty Editor:
// the icon is 128×128, a screenshot is at most 5 MB.
//
// The images live as files under data\ui\mod\ (the /ui/ route already serves App.UiDir), never inside
// settings.json — a screenshot would turn the settings file into megabytes of base64.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Linq;

static class Mod
{
    public const string DefaultTitle = "Heat Soundtrack";
    public const string DefaultAuthor = "Kitivski + Claude";
    public const string DefaultLink = "https://kotovskivan.github.io/HeatSoundtrack/";
    public const string Site = "github.com/leonredfish/HeatSoundtrack";

    public const int IconSize = 128;                       // Frosty Editor refuses anything bigger than 128×128
    public const int ShotSlots = 4;                        // ModSettings has exactly four screenshot slots
    public const long ShotMax = 5 * 1024 * 1024;           // Mod Manager's own limit per screenshot
    public const int ShotW = 1920, ShotH = 1080;           // what we scale down to: 4 × 5 MB would double the mod
    public const int TitleMax = 60, DescMax = 2000;
    public const long ImageMax = 8 * 1024 * 1024;          // what the window may send (before scaling)

    public static string Dir { get { return Path.Combine(App.UiDir, "mod"); } }
    public static string IconPath { get { return Path.Combine(Dir, "icon.png"); } }
    public static string ShotPath(int i) { return Path.Combine(Dir, "shot" + i + ".png"); }
    public static bool HasIcon { get { return File.Exists(IconPath); } }

    // the screenshots that exist, in slot order — slots stay contiguous when they go into the mod
    public static List<string> Shots()
    {
        var res = new List<string>();
        for (int i = 0; i < ShotSlots; i++) if (File.Exists(ShotPath(i))) res.Add(ShotPath(i));
        return res;
    }
    public static int ShotCount { get { return Shots().Count; } }

    // the line every description ends with unless the user turns it off
    // ASCII only: Frosty writes the mod header one char per byte and reads it back one byte per char, so a single
    // non-ASCII character turns into mojibake in Mod Manager (an em dash came back as "¡ª").
    public static string Signature() { return "Built with Heat Soundtrack " + App.Version + " - " + Site; }

    // the description the program always wrote, moved out of Worker so the window can show it too.
    // The UNITE tail is built by the worker (it knows how many waves were replaced); the window passes "" there,
    // so the preview in the dialog can differ from the written text only in that sentence.
    public static string AutoDescription(string preset, string ownSongs, int garage, int cityDay, int cityNight, int raceDay, int raceNight,
                                         bool chatterMuted, string uniteExtra)
    {
        return (preset != null ? "Profile: " + preset + ". " : "") + (ownSongs != null && ownSongs != "" ? "Own songs: " + ownSongs + ". " : "")
            + "Tracks: garage " + garage + ", city day " + cityDay + ", city night " + cityNight + ", race day " + raceDay + ", race night " + raceNight
            + (chatterMuted ? ". In-drive chatter (Ana, crew, hints) and menu narrator muted, cutscenes untouched" : "")
            + (uniteExtra ?? "")
            + ". Made with Heat Soundtrack (fan-made, not affiliated with EA).";
    }

    // what actually goes into the mod: the user's text or the automatic one, plus the signature line
    public static string Description(ModInfo m, string auto)
    {
        bool own = m.customDesc && !string.IsNullOrEmpty(m.desc);
        string d = Clean(own ? m.desc : auto);
        // DescMax guards what the user types. The automatic description is ours and can be longer than that
        // (a full list of 50 song names is over 2 000 chars) — cutting it would drop the tracks and the thanks line.
        if (own && d.Length > DescMax) d = d.Substring(0, DescMax).TrimEnd();
        if (m.sign) d = (d == "" ? "" : d + "\n" + "\n") + Signature();
        return Ascii(d);
    }

    // what Frosty's single-byte header can carry: typographic punctuation folded to ASCII, Cyrillic transliterated
    // (the same idea as the in-game track names), everything else — CJK, emoji — becomes "?" because the format has
    // no place for it. Title, author, link and description all go through this on the way into the mod.
    static readonly Dictionary<char, string> Fold = new Dictionary<char, string> {
        {'\u2013', "-"}, {'\u2014', "-"}, {'\u2015', "-"}, {'\u2212', "-"},
        {'\u2018', "'"}, {'\u2019', "'"}, {'\u201C', "\""}, {'\u201D', "\""}, {'\u201E', "\""},
        {'\u00AB', "\""}, {'\u00BB', "\""}, {'\u2026', "..."}, {'\u2022', "*"}, {'\u00B7', "."},
        {'\u00D7', "x"}, {'\u00A0', " "}, {'\u2009', " "}, {'\u202F', " "},
        {'\u0430', "a"}, {'\u0431', "b"}, {'\u0432', "v"}, {'\u0433', "h"}, {'\u0491', "g"}, {'\u0434', "d"},
        {'\u0435', "e"}, {'\u0454', "ye"}, {'\u0436', "zh"}, {'\u0437', "z"}, {'\u0438', "y"}, {'\u0456', "i"},
        {'\u0457', "yi"}, {'\u0439', "y"}, {'\u043A', "k"}, {'\u043B', "l"}, {'\u043C', "m"}, {'\u043D', "n"},
        {'\u043E', "o"}, {'\u043F', "p"}, {'\u0440', "r"}, {'\u0441', "s"}, {'\u0442', "t"}, {'\u0443', "u"},
        {'\u0444', "f"}, {'\u0445', "kh"}, {'\u0446', "ts"}, {'\u0447', "ch"}, {'\u0448', "sh"}, {'\u0449', "shch"},
        {'\u044C', ""}, {'\u044E', "yu"}, {'\u044F', "ya"}, {'\u044B', "y"}, {'\u044D', "e"}, {'\u0451', "yo"}
    };

    public static string Ascii(string s)
    {
        if (string.IsNullOrEmpty(s)) return "";
        var sb = new System.Text.StringBuilder(s.Length);
        foreach (char ch in s)
        {
            if (ch == '\n' || ch == '\t' || (ch >= 32 && ch < 127)) { sb.Append(ch); continue; }
            string r;
            if (Fold.TryGetValue(ch, out r)) { sb.Append(r); continue; }
            if (Fold.TryGetValue(char.ToLowerInvariant(ch), out r)) { sb.Append(char.IsUpper(ch) ? r.ToUpperInvariant() : r); continue; }
            sb.Append('?');
        }
        return sb.ToString();
    }

    static string Clean(string s)
    {
        if (s == null) return "";
        return s.Replace("\r\n", "\n").Replace('\r', '\n').Trim();
    }

    // the file the build writes, named after the title the user set: then the name in the prompt, in the Mods
    // folder and in Mod Manager all agree. ASCII for the same reason as the header; whatever Windows refuses
    // in a file name becomes a dash.
    public static string FileName(string title)
    {
        string n = Ascii(title);
        char[] bad = Path.GetInvalidFileNameChars();
        var sb = new System.Text.StringBuilder(n.Length);
        foreach (char c in n) sb.Append(Array.IndexOf(bad, c) >= 0 ? '-' : c);
        n = sb.ToString();
        while (n.Contains("  ")) n = n.Replace("  ", " ");
        n = n.Trim().TrimEnd('.');
        if (n.Length > 60) n = n.Substring(0, 60).TrimEnd();
        if (n.Length == 0) n = DefaultTitle;          // the same name the default title gives
        return n + ".fbmod";
    }

    // the title and the version as they go into the mod (ASCII, the default when the user left them empty)
    public static string TitleOf(ModInfo m) { return Ascii(string.IsNullOrEmpty(m.title) ? DefaultTitle : m.title); }
    public static string VersionOf(ModInfo m) { return Ascii(string.IsNullOrEmpty(m.version) ? App.Version : m.version); }

    // ---------- what the window sees ----------
    public static Dictionary<string, object> View(string auto)
    {
        var m = Settings.Get().mod;
        return new Dictionary<string, object> {
            { "title", m.title }, { "author", m.author }, { "desc", m.desc }, { "link", m.link }, { "version", m.version },
            { "customDesc", m.customDesc }, { "sign", m.sign },
            { "icon", HasIcon ? "/ui/mod/icon.png?v=" + Stamp(IconPath) : null },
            { "shots", Shots().Select(p => "/ui/mod/" + Path.GetFileName(p) + "?v=" + Stamp(p)).ToList() },
            // what the build would actually write: the .fbmod name and the text inside it (single-byte header, so ASCII)
            { "file", FileName(TitleOf(m)) },
            { "written", new Dictionary<string, object> {
                { "title", TitleOf(m) }, { "version", VersionOf(m) },
                { "author", Ascii(string.IsNullOrEmpty(m.author) ? DefaultAuthor : m.author) },
                { "link", Ascii(string.IsNullOrEmpty(m.link) ? DefaultLink : m.link) },
                { "desc", Description(m, auto) } } },
            { "defaults", new Dictionary<string, object> {
                { "title", DefaultTitle }, { "author", DefaultAuthor }, { "link", DefaultLink }, { "version", App.Version },
                { "desc", auto }, { "sign", Signature() } } } };
    }

    static long Stamp(string p)
    {
        try { return File.GetLastWriteTimeUtc(p).Ticks; } catch { return 0; }
    }

    // ---------- what the build gets ----------
    public static Dictionary<string, object> Job()
    {
        var m = Settings.Get().mod;
        return new Dictionary<string, object> {
            { "title", m.title }, { "author", m.author }, { "link", m.link }, { "version", m.version },
            { "desc", m.desc }, { "customDesc", m.customDesc }, { "sign", m.sign },
            { "icon", HasIcon ? IconPath : null },
            { "shots", Shots() } };
    }

    // ---------- editing ----------
    public static void Set(Dictionary<string, object> b)
    {
        App.Log("mod: saving presentation — title \"" + Music.Cut(b.ContainsKey("title") ? b["title"] as string : null, TitleMax) + "\", "
            + (b.ContainsKey("desc") ? "description " + ((b["desc"] as string) ?? "").Length + " chars" : "description untouched")
            + ", customDesc=" + (b.ContainsKey("customDesc") ? Convert.ToString(b["customDesc"]) : "?")
            + ", sign=" + (b.ContainsKey("sign") ? Convert.ToString(b["sign"]) : "?"));
        object v;
        Settings.Edit(x =>
        {
            var m = x.mod;
            if (b.TryGetValue("title", out v)) m.title = Music.Cut(v as string, TitleMax);
            if (b.TryGetValue("author", out v)) m.author = Music.Cut(v as string, TitleMax);
            if (b.TryGetValue("link", out v)) m.link = Music.Cut(v as string, 200);
            if (b.TryGetValue("version", out v)) m.version = Music.Cut(v as string, 20);
            if (b.TryGetValue("desc", out v))
            {
                string d = Clean(v as string);
                m.desc = d.Length > DescMax ? d.Substring(0, DescMax) : d;
            }
            if (b.TryGetValue("customDesc", out v) && v is bool) m.customDesc = (bool)v;
            // a custom description without the text is not custom at all: the build would silently write the
            // automatic one, and the text the user typed would be gone from settings.json
            if (m.customDesc && string.IsNullOrEmpty(m.desc)) { m.customDesc = false; App.Log("mod: custom description came in empty, keeping the automatic one"); }
            if (b.TryGetValue("sign", out v) && v is bool) m.sign = (bool)v;
        });
    }

    // back to what the program wrote before any of this existed
    public static void Reset()
    {
        Settings.Edit(x => x.mod = new ModInfo());
        try
        {
            if (Directory.Exists(Dir)) Directory.Delete(Dir, true);
        }
        catch (Exception e) { App.Log("mod reset: " + e.Message); }
    }

    // ---------- images ----------
    // PNG in (what the window painted), PNG out. The window already crops and scales; the program only
    // guarantees the two limits Frosty has, so a hand-copied 4000×3000 file cannot get into the mod.
    public static void SaveIcon(byte[] png) { Write(png, IconPath, IconSize, IconSize, true); }
    public static void SaveShot(byte[] png, int i)
    {
        if (i < 0 || i >= ShotSlots) throw new UserError("modShotIndex", i.ToString());
        Write(png, ShotPath(i), ShotW, ShotH, false);
    }
    public static void DelIcon()
    {
        try { if (File.Exists(IconPath)) File.Delete(IconPath); } catch (Exception e) { App.Log("mod icon delete: " + e.Message); }
    }
    public static void DelShot(int i)
    {
        if (i < 0 || i >= ShotSlots) throw new UserError("modShotIndex", i.ToString());
        try { if (File.Exists(ShotPath(i))) File.Delete(ShotPath(i)); } catch (Exception e) { App.Log("mod shot delete " + i + ": " + e.Message); }
    }

    static void Write(byte[] png, string path, int maxW, int maxH, bool square)
    {
        if (png == null || png.Length <= 8 || png.Length > ImageMax) throw new UserError("badImage");
        if (png[0] != 0x89 || png[1] != 'P' || png[2] != 'N' || png[3] != 'G') throw new UserError("badImage");
        byte[] outBytes;
        try { outBytes = Resize(png, maxW, maxH, square); }
        catch (Exception e) { App.Log("mod image: " + e.Message); throw new UserError("badImage"); }
        if (outBytes.Length > ShotMax) throw new UserError("modShotBig", (outBytes.Length / 1048576) + "");
        Directory.CreateDirectory(Dir);
        File.WriteAllBytes(path, outBytes);
    }

    // square: centre-crop to a square, then scale to exactly maxW × maxH (the icon)
    // otherwise: scale down to fit inside maxW × maxH, never up
    static byte[] Resize(byte[] data, int maxW, int maxH, bool square)
    {
        using (var src = new Bitmap(new MemoryStream(data)))
        {
            int sw = src.Width, sh = src.Height, tw, th;
            Rectangle crop = new Rectangle(0, 0, sw, sh);
            if (square)
            {
                int side = Math.Min(sw, sh);
                crop = new Rectangle((sw - side) / 2, (sh - side) / 2, side, side);
                tw = th = maxW;
            }
            else
            {
                double k = Math.Min(1.0, Math.Min((double)maxW / sw, (double)maxH / sh));
                tw = Math.Max(1, (int)Math.Round(sw * k)); th = Math.Max(1, (int)Math.Round(sh * k));
            }
            using (var dst = new Bitmap(tw, th, PixelFormat.Format32bppArgb))
            using (var g = Graphics.FromImage(dst))
            using (var ms = new MemoryStream())
            {
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.DrawImage(src, new Rectangle(0, 0, tw, th), crop, GraphicsUnit.Pixel);
                dst.Save(ms, ImageFormat.Png);
                return ms.ToArray();
            }
        }
    }
}
