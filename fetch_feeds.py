import json, os, re, html, gzip, time, urllib.request, urllib.parse, urllib.error, xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta
from email.utils import parsedate_to_datetime

UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
      "Accept": "application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.8",
      "Accept-Language": "it-IT,it;q=0.9,en;q=0.8"}
OUT = "data.json"

def get(url, timeout=30):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()

def clean(t):
    return html.unescape(re.sub(r"<[^>]+>", "", t or "")).strip()[:300]

def iso(s):
    try:
        return parsedate_to_datetime(s).astimezone(timezone.utc).isoformat()
    except Exception:
        return s or ""

def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())

def rss(url, source, lang):
    raw = get(url)
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    raw = raw.lstrip(b"\xef\xbb\xbf \r\n\t")
    try:
        if not (raw.startswith(b"<?xml") or raw.startswith(b"<rss") or raw.startswith(b"<feed")):
            raise ValueError("non XML")
        root = ET.fromstring(raw)
    except Exception:
        head = re.sub(r"\s+", " ", raw[:90].decode("utf-8", "replace"))
        raise ValueError("len=%d head=%s" % (len(raw), head))
    out = []
    for it in root.iter("item"):
        out.append({"title": clean(it.findtext("title")), "link": (it.findtext("link") or "").strip(),
                    "date": iso(it.findtext("pubDate")), "summary": clean(it.findtext("description")),
                    "source": source, "lang": lang})
    if not out:
        ns = "{http://www.w3.org/2005/Atom}"
        for e in root.iter(ns + "entry"):
            l = e.find(ns + "link")
            out.append({"title": clean(e.findtext(ns + "title")),
                        "link": l.get("href") if l is not None else "",
                        "date": e.findtext(ns + "updated") or "",
                        "summary": clean(e.findtext(ns + "summary")),
                        "source": source, "lang": lang})
    return out[:25]

def news_multi(items):
    out, errors = [], []
    for urls, source, lang in items:
        last = ""
        for url in urls:
            try:
                out += rss(url, source, lang)
                last = ""
                break
            except Exception as e:
                last = str(e)[:100]
        if last:
            errors.append(source + ": " + last)
    if not out and errors:
        raise RuntimeError(" | ".join(errors))
    return out

def kev():
    d = json.loads(get("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"))
    v = sorted(d["vulnerabilities"], key=lambda x: x["dateAdded"], reverse=True)[:150]
    return [{"cve": x["cveID"], "vendor": x["vendorProject"], "product": x["product"],
             "name": x["vulnerabilityName"], "added": x["dateAdded"], "due": x.get("dueDate", ""),
             "ransomware": x.get("knownRansomwareCampaignUse", "Unknown")} for x in v]

def feodo():
    d = json.loads(get("https://feodotracker.abuse.ch/downloads/ipblocklist.json"))
    return [{"ip": x.get("ip_address"), "port": x.get("port"), "malware": x.get("malware"),
             "country": x.get("country"), "status": x.get("status"),
             "first_seen": x.get("first_seen"), "last_online": x.get("last_online")} for x in d][:300]

def victims(url, limit):
    d = json.loads(get(url))
    out = []
    for x in d:
        out.append({"victim": x.get("victim") or x.get("post_title") or "",
                    "group": x.get("group") or x.get("group_name") or "",
                    "country": x.get("country") or "", "sector": x.get("activity") or "",
                    "date": x.get("discovered") or x.get("published") or "",
                    "site": x.get("website") or "", "desc": clean(x.get("description")),
                    "link": x.get("permalink") or x.get("post_url") or x.get("url") or ""})
    out.sort(key=lambda v: v["date"], reverse=True)
    return out[:limit]

def groups():
    d = json.loads(get("https://api.ransomware.live/v2/groups"))
    out = {}
    known = {"name", "description", "profile", "locations"}
    for g in d:
        name = (g.get("name") or "").strip()
        if not name:
            continue
        prof = g.get("profile") or []
        extra = {k: str(v)[:200] for k, v in g.items()
                 if k not in known and isinstance(v, (str, int, float)) and v not in ("", None)}
        out[name.lower()] = {"name": name, "desc": clean(g.get("description") or ""),
                             "profile": [p for p in prof if isinstance(p, str) and p.startswith("http")][:5],
                             "sites": len(g.get("locations") or []), "extra": extra}
    return out

GALAXY_URLS = [
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/ransomware.json",
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"]

def galaxy():
    out, errors = {}, []
    for url in GALAXY_URLS:
        try:
            d = json.loads(get(url, timeout=120))
        except Exception as e:
            errors.append(str(e)[:60])
            continue
        for v in d.get("values", []):
            name = (v.get("value") or "").strip()
            if not name:
                continue
            meta = v.get("meta") or {}
            syn = [s for s in (meta.get("synonyms") or []) if isinstance(s, str)][:15]
            refs = [r for r in (meta.get("refs") or []) if isinstance(r, str) and r.startswith("http")][:5]
            key = name.lower()
            cur = out.get(key)
            if cur:
                cur["synonyms"] = list(dict.fromkeys(cur["synonyms"] + syn))[:20]
                cur["refs"] = list(dict.fromkeys(cur["refs"] + refs))[:6]
                if not cur["desc"]:
                    cur["desc"] = clean(v.get("description") or "")
            else:
                mv = lambda x: ", ".join(map(str, x)) if isinstance(x, list) else str(x or "")
                out[key] = {"name": name, "desc": clean(v.get("description") or ""),
                            "synonyms": syn, "refs": refs,
                            "sponsor": mv(meta.get("cfr-suspected-state-sponsor"))[:60],
                            "kind": mv(meta.get("cfr-type-of-incident"))[:80],
                            "country": mv(meta.get("country"))[:40]}
    if not out:
        raise RuntimeError("; ".join(errors) or "nessun dato Galaxy")
    return out

def alias_index(gal):
    idx = {}
    for g in gal.values():
        names = {norm(g["name"])} | {norm(s) for s in g["synonyms"]}
        names.discard("")
        for n in names:
            idx.setdefault(n, set()).update(names)
    return idx

MITRE_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
ALIASES = {
    "alphv": ["blackcat"], "blackcat": ["alphv"],
    "revil": ["sodinokibi"], "sodinokibi": ["revil"],
    "blackmatter": ["darkside"], "darkside": ["blackmatter"],
    "royal": ["blacksuit"], "blacksuit": ["royal"],
    "wizardspider": ["conti", "ryuk"], "conti": ["wizardspider"],
    "lockbit": ["lockbit20", "lockbit30"],
    "evilcorp": ["indrik", "dridex"]}

def mitre(wanted, aidx):
    objs = json.loads(get(MITRE_URL, timeout=180))["objects"]
    live = {o["id"]: o for o in objs if not o.get("revoked") and not o.get("x_mitre_deprecated")}
    patterns = {i: o for i, o in live.items() if o["type"] == "attack-pattern"}
    index = {}
    for o in live.values():
        if o["type"] in ("intrusion-set", "malware", "tool"):
            for n in [o["name"]] + o.get("aliases", []) + o.get("x_mitre_aliases", []):
                index.setdefault(norm(n), {})[o["id"]] = o
    uses, sw_used = {}, {}
    for r in live.values():
        if r["type"] != "relationship" or r.get("relationship_type") != "uses":
            continue
        s, t = r["source_ref"], r["target_ref"]
        if t in patterns:
            uses.setdefault(s, set()).add(t)
        elif t in live and live[t]["type"] in ("malware", "tool") and s in live and live[s]["type"] == "intrusion-set":
            sw_used.setdefault(s, set()).add(t)

    def ext(o):
        for e in o.get("external_references", []):
            if e.get("source_name") == "mitre-attack":
                return e.get("external_id", ""), e.get("url", "")
        return "", ""

    def find(k):
        c = dict(index.get(k) or {})
        if not c:
            c = dict(index.get(re.sub(r"\d+$", "", k)) or {})
        if not c and len(k) >= 5:
            for name, objs_ in index.items():
                if name.startswith(k):
                    c.update(objs_)
        return c

    out = {}
    for w in wanted:
        k = norm(w)
        if len(k) < 3:
            continue
        cands = find(k)
        alias = set(ALIASES.get(k, [])) | set(aidx.get(k, set()))
        alias.discard(k)
        for a in alias:
            if len(a) >= 3:
                cands.update(index.get(a) or {})
        res = []
        for o in list(cands.values())[:4]:
            ids = set(uses.get(o["id"], []))
            if o["type"] == "intrusion-set":
                for sid in sw_used.get(o["id"], []):
                    ids |= uses.get(sid, set())
            tech = []
            for pid in ids:
                p = patterns[pid]
                tid, url = ext(p)
                tech.append({"id": tid, "name": p["name"], "url": url,
                             "tactics": [kc["phase_name"] for kc in p.get("kill_chain_phases", [])]})
            tech.sort(key=lambda t: t["id"])
            eid, eurl = ext(o)
            res.append({"name": o["name"], "id": eid, "url": eurl,
                        "type": "Gruppo" if o["type"] == "intrusion-set" else "Software",
                        "techniques": tech})
        if res:
            out[w.lower()] = res
    return out

def world():
    d = json.loads(get("https://raw.githubusercontent.com/johan/world.geo.json/master/countries.geo.json", timeout=60))
    out = []
    for f in d["features"]:
        g = f.get("geometry") or {}
        t, c = g.get("type"), g.get("coordinates")
        polys = c if t == "MultiPolygon" else [c] if t == "Polygon" else []
        out.append({"id": f.get("id"), "n": (f.get("properties") or {}).get("name", ""),
                    "p": [[[round(p[0], 1), round(p[1], 1)] for p in poly[0]] for poly in polys if poly]})
    return out

ITALY_URLS = ["https://raw.githubusercontent.com/openpolis/geojson-italy/master/geojson/limits_IT_regions.geojson"]

def italy():
    d, last = None, None
    for u in ITALY_URLS:
        try:
            d = json.loads(get(u, timeout=90))
            break
        except Exception as e:
            last = e
    if d is None:
        raise RuntimeError("confini regioni non scaricabili: " + str(last)[:100])
    out = []
    for f in d["features"]:
        pr = f.get("properties") or {}
        name = pr.get("reg_name") or pr.get("name") or ""
        g = f.get("geometry") or {}
        c, t = g.get("coordinates"), g.get("type")
        polys = c if t == "MultiPolygon" else [c] if t == "Polygon" else []
        rings = []
        for poly in polys:
            if not poly:
                continue
            ring = [[round(p[0], 2), round(p[1], 2)] for p in poly[0][::2]]
            if len(ring) >= 4:
                rings.append(ring)
        out.append({"n": name, "p": rings})
    return out

GEO_UA = {"User-Agent": "ThreatIntelHub/1.0 (OSINT dashboard; https://github.com/Renegade1987/threatintel)",
          "Accept-Language": "it"}
STOP = {"srl", "spa", "snc", "sas", "the", "and", "group", "italia", "italy", "gruppo", "studio", "soc", "coop", "del", "della", "dei", "per"}
BAD_CAT = {"place", "highway", "boundary", "waterway", "natural", "landuse", "railway"}
MANUAL_HQ = {}

def geocode(name):
    toks = [t for t in re.findall(r"[a-z0-9]+", name.lower()) if len(t) >= 3 and t not in STOP]
    if not toks:
        return None
    q = urllib.parse.urlencode({"q": name, "countrycodes": "it", "format": "jsonv2", "limit": 5, "addressdetails": 1})
    req = urllib.request.Request("https://nominatim.openstreetmap.org/search?" + q, headers=GEO_UA)
    with urllib.request.urlopen(req, timeout=20) as r:
        res = json.loads(r.read())
    for x in res:
        if x.get("category") in BAD_CAT:
            continue
        if norm(toks[0]) not in norm(x.get("name") or ""):
            continue
        a = x.get("address") or {}
        city = a.get("city") or a.get("town") or a.get("village") or a.get("municipality") or ""
        return {"ok": True, "lat": round(float(x["lat"]), 4), "lon": round(float(x["lon"]), 4),
                "city": city, "label": (x.get("display_name") or "")[:120], "conf": "stimata"}
    return None

def build_geo(vs, cache, budget=40):
    geo, used = {}, 0
    for v in vs:
        nm = v.get("victim") or ""
        k = norm(nm)
        if not k or k in geo:
            continue
        if k in MANUAL_HQ:
            c, la, lo = MANUAL_HQ[k]
            geo[k] = {"ok": True, "lat": la, "lon": lo, "city": c, "label": "manuale", "conf": "manuale"}
        elif k in cache:
            geo[k] = cache[k]
        elif used < budget:
            used += 1
            try:
                geo[k] = geocode(nm) or {"ok": False}
            except urllib.error.HTTPError as e:
                if e.code in (429, 403):
                    break
            except Exception:
                pass
            time.sleep(1.1)
    return geo

# ---------------------------------------------------------------- CVE
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
KW_RE = re.compile(r"critic|zero[- ]?day|sfruttat|actively exploited|exploited|\brce\b|remote code|vulnerabilit", re.I)
NVD_LOOKUPS = 8

def nvd_parse(c):
    desc = next((d.get("value", "") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    mt = c.get("metrics") or {}
    score, sev = None, ""
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if mt.get(k):
            m = mt[k][0]
            cd = m.get("cvssData") or {}
            score = cd.get("baseScore")
            sev = cd.get("baseSeverity") or m.get("baseSeverity") or ""
            break
    return {"desc": clean(desc), "cvss": score, "sev": sev, "published": (c.get("published") or "")[:10]}

def nvd_critical():
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=7)
    f = "%Y-%m-%dT%H:%M:%S.000"
    q = urllib.parse.urlencode({"cvssV3Severity": "CRITICAL", "pubStartDate": start.strftime(f),
                                "pubEndDate": end.strftime(f), "resultsPerPage": 100})
    d = json.loads(get("https://services.nvd.nist.gov/rest/json/cves/2.0?" + q, timeout=60))
    out = {}
    for v in d.get("vulnerabilities", []):
        c = v.get("cve") or {}
        if c.get("id"):
            out[c["id"].upper()] = nvd_parse(c)
    top = sorted(out.items(), key=lambda kv: kv[1]["cvss"] or 0, reverse=True)[:40]
    return dict(top)

def nvd_lookup(cid):
    d = json.loads(get("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cid, timeout=40))
    v = d.get("vulnerabilities") or []
    return nvd_parse(v[0]["cve"]) if v else None

def epss(ids):
    out, ids = {}, list(ids)
    for i in range(0, len(ids), 40):
        try:
            d = json.loads(get("https://api.first.org/data/v1/epss?cve=" + ",".join(ids[i:i + 40]), timeout=30))
            for r in d.get("data", []):
                out[r["cve"].upper()] = (float(r["epss"]), float(r.get("percentile", 0)))
        except Exception:
            pass
    return out

def cve_mentions(groups_):
    m = {}
    for kind, items in groups_:
        for n in items:
            text = (n.get("title") or "") + " " + (n.get("summary") or "")
            for c in {x.upper() for x in CVE_RE.findall(text)}:
                lst = m.setdefault(c, [])
                if not any(x["link"] == n.get("link") for x in lst):
                    lst.append({"title": n.get("title", ""), "link": n.get("link", ""),
                                "source": n.get("source", ""), "kind": kind, "date": n.get("date", "")})
    return m

def build_cves(data, old):
    ment = cve_mentions([("Bollettino", data.get("bulletins", [])), ("Notizie", data.get("news_it", [])),
                         ("Notizie", data.get("news_en", [])), ("Notizie", data.get("advisories", []))])
    kev_m = {k["cve"].upper(): k for k in data.get("kev", [])}
    prev = {c["cve"]: c for c in old.get("cves", [])}
    crit = {}
    try:
        crit = nvd_critical()
        time.sleep(6.5)
    except Exception:
        pass
    ent = {}
    for i in set(ment) | set(kev_m) | set(crit) | set(prev):
        p, k, n = prev.get(i, {}), kev_m.get(i), crit.get(i)
        e = {"cve": i, "desc": p.get("desc", ""), "cvss": p.get("cvss"), "sev": p.get("sev", ""),
             "published": p.get("published", ""), "vendor": "", "product": "", "ransomware": "",
             "added": "", "kev": bool(k), "epss": p.get("epss"), "pct": p.get("pct")}
        if n:
            e.update(desc=n["desc"], cvss=n["cvss"], sev=n["sev"], published=n["published"])
        if k:
            e.update(vendor=k["vendor"], product=k["product"], ransomware=k["ransomware"], added=k["added"])
            if not e["desc"]:
                e["desc"] = k["name"]
        mm = ment.get(i) or p.get("mentions") or []
        e["mentions"] = mm[:6]
        s = []
        if k:
            s.append("CISA KEV")
        if any(x["kind"] == "Bollettino" for x in mm):
            s.append("Bollettino")
        if any(x["kind"] == "Notizie" for x in mm):
            s.append("Notizie")
        if n:
            s.append("NVD critica")
        e["sources"] = s
        if s:
            ent[i] = e
    need = sorted([e for e in ent.values() if e["cvss"] is None],
                  key=lambda e: (0 if "Bollettino" in e["sources"] else 1 if e["mentions"] else 2))
    for e in need[:NVD_LOOKUPS]:
        try:
            r = nvd_lookup(e["cve"])
            if r:
                e.update(r)
        except urllib.error.HTTPError as ex:
            if ex.code in (403, 429):
                break
        except Exception:
            pass
        time.sleep(6.5)
    ep = epss(ent.keys())
    for i, e in ent.items():
        if i in ep:
            e["epss"], e["pct"] = round(ep[i][0], 4), round(ep[i][1], 4)
    return sorted(ent.values(), key=lambda e: ("Bollettino" in e["sources"], e["cvss"] or 0, e["added"] or e["published"]),
                  reverse=True)[:400]

def vuln_alerts(data):
    out, seen = [], set()
    for items in (data.get("bulletins", []), data.get("news_it", []), data.get("news_en", [])):
        for n in items:
            t = (n.get("title") or "") + " " + (n.get("summary") or "")
            if KW_RE.search(n.get("title") or "") and not CVE_RE.search(t) and n.get("link") not in seen:
                seen.add(n.get("link"))
                out.append(n)
    out.sort(key=lambda x: x.get("date", ""), reverse=True)
    return out[:40]

# ---------------------------------------------------------------- esecuzione
old = {}
if os.path.exists(OUT):
    try:
        old = json.load(open(OUT, encoding="utf-8"))
    except Exception:
        old = {}

now = datetime.now(timezone.utc).isoformat()
data, status = {}, []

def run(key, label, fn, default):
    try:
        data[key] = fn()
        status.append({"feed": label, "ok": True, "count": len(data[key]), "updated": now, "error": ""})
    except Exception as e:
        data[key] = old.get(key, default)
        prev = next((s for s in old.get("status", []) if s["feed"] == label), {})
        status.append({"feed": label, "ok": False, "count": len(data[key]),
                       "updated": prev.get("updated", ""), "error": str(e)[:400]})

run("kev", "CISA KEV", kev, [])
run("c2", "Feodo Tracker", feodo, [])
run("it_victims", "ransomware.live (Italia)", lambda: victims("https://api.ransomware.live/v2/countryvictims/IT", 300), [])
run("world_victims", "ransomware.live (mondo)", lambda: victims("https://api.ransomware.live/v2/recentvictims", 100), [])
run("groups", "ransomware.live (gruppi)", groups, {})
run("news_it", "Notizie IT", lambda: news_multi([
    (["https://www.redhotcyber.com/feed/",
      "https://news.google.com/rss/search?q=site:redhotcyber.com&hl=it&gl=IT&ceid=IT:it",
      "https://news.google.com/rss/search?q=%22Red+Hot+Cyber%22&hl=it&gl=IT&ceid=IT:it"], "Red Hot Cyber", "it"),
    (["https://www.cybersecurity360.it/feed/",
      "https://news.google.com/rss/search?q=site:cybersecurity360.it&hl=it&gl=IT&ceid=IT:it",
      "https://news.google.com/rss/search?q=cybersecurity360&hl=it&gl=IT&ceid=IT:it"], "Cybersecurity360", "it"),
    (["https://news.google.com/rss/search?q=ransomware+OR+attacco+hacker+OR+cyberattacco+Italia&hl=it&gl=IT&ceid=IT:it"],
     "Google News (cyber Italia)", "it")]), [])
run("news_en", "Notizie EN", lambda: news_multi([
    (["https://www.bleepingcomputer.com/feed/"], "BleepingComputer", "en"),
    (["https://feeds.feedburner.com/securityweek"], "SecurityWeek", "en"),
    (["https://therecord.media/feed"], "The Record", "en"),
    (["https://feeds.feedburner.com/TheHackersNews"], "The Hacker News", "en")]), [])
run("bulletins", "Bollettini istituzionali", lambda: news_multi([
    (["https://www.csirt.gov.it/csirt-sito/feed/csirt-rss-feed.xml",
      "https://www.csirt.gov.it/it/feed/rss.xml",
      "https://news.google.com/rss/search?q=%22CSIRT+Italia%22+OR+%22CSIRT%22+bollettino+alert&hl=it&gl=IT&ceid=IT:it"],
     "CSIRT Italia", "it"),
    (["https://www.acn.gov.it/rss",
      "https://news.google.com/rss/search?q=%22Agenzia+per+la+Cybersecurity+Nazionale%22+OR+%22ACN%22+cybersecurity&hl=it&gl=IT&ceid=IT:it"],
     "ACN", "it"),
    (["https://news.google.com/rss/search?q=CSIRT+Italia+vulnerabilit%C3%A0+critica+OR+zero-day+OR+sfruttata&hl=it&gl=IT&ceid=IT:it"],
     "Google News (vulnerabilità)", "it")]), [])
run("advisories", "Advisory CISA", lambda: news_multi([
    (["https://www.cisa.gov/cybersecurity-advisories/all.xml"], "CISA Advisories", "en")]), [])
run("news_fin", "Notizie Banking & Insurance", lambda: news_multi([
    (["https://news.google.com/rss/search?q=banca+OR+banche+OR+assicurazioni+OR+assicurativa+attacco+hacker+OR+ransomware+OR+data+breach&hl=it&gl=IT&ceid=IT:it"],
     "Google News (banche e assicurazioni)", "it"),
    (["https://news.google.com/rss/search?q=Italy+bank+OR+insurance+ransomware+OR+cyberattack+OR+breach&hl=en&gl=IT&ceid=IT:en"],
     "Google News (Italy banking EN)", "en")]), [])
run("news_rep", "Phishing e frodi online (Italia)", lambda: news_multi([
    (["https://news.google.com/rss/search?q=phishing+OR+typosquatting+OR+%22sito+falso%22+OR+%22dominio+fasullo%22+Italia&hl=it&gl=IT&ceid=IT:it"],
     "Google News (phishing Italia)", "it"),
    (["https://news.google.com/rss/search?q=%22CERT-AgID%22+phishing+OR+campagna+OR+malware&hl=it&gl=IT&ceid=IT:it"],
     "Google News (CERT-AgID)", "it")]), [])
run("galaxy", "MISP Galaxy", galaxy, {})
for n in ("news_it", "news_en", "bulletins", "advisories", "news_fin"):
    data[n].sort(key=lambda x: x.get("date", ""), reverse=True)

run("cves", "CVE (KEV + bollettini + NVD)", lambda: build_cves(data, old), [])
run("vuln_alerts", "Segnalazioni critiche senza CVE", lambda: vuln_alerts(data), [])

gal = data.get("galaxy") or {}
aidx = alias_index(gal)
gmap = {}
for g in gal.values():
    gmap[norm(g["name"])] = g
    for s in g["synonyms"]:
        gmap.setdefault(norm(s), g)
for key, info in (data.get("groups") or {}).items():
    g = gmap.get(norm(info.get("name", key)))
    if not g:
        continue
    if not info.get("desc"):
        info["desc"] = g["desc"]
    if g["synonyms"]:
        info.setdefault("extra", {})["alias (MISP Galaxy)"] = ", ".join(g["synonyms"][:8])
    info["profile"] = list(dict.fromkeys((info.get("profile") or []) + g["refs"]))[:6]

wanted = {g["name"] for g in (data.get("groups") or {}).values()}
for key in ("it_victims", "world_victims"):
    wanted |= {v["group"] for v in data.get(key, []) if v.get("group")}
run("mitre", "MITRE ATT&CK", lambda: mitre(wanted, aidx), {})

GROUP_ATTR = {
    "noname05716": ("Hacktivismo", "Filo-russo, attacchi DDoS"),
    "killnet": ("Hacktivismo", "Filo-russo, attacchi DDoS"),
    "anonymoussudan": ("Hacktivismo", "Attacchi DDoS"),
    "handala": ("Statale", "Persona hacktivista collegata all'Iran, secondo fonti pubbliche"),
    "cyberav3ngers": ("Statale", "Collegato ai CGRI iraniani, secondo fonti pubbliche"),
    "mosesstaff": ("Statale", "Collegato all'Iran, secondo fonti pubbliche"),
    "lazarus": ("Statale", "Corea del Nord"),
}

def group_attrs():
    names = {g["name"] for g in (data.get("groups") or {}).values()}
    for key in ("it_victims", "world_victims"):
        names |= {v["group"] for v in data.get(key, []) if v.get("group")}
    out = {}
    for n in names:
        k = norm(n)
        t, note = GROUP_ATTR.get(k, ("", ""))
        g = gmap.get(k) or {}
        sp = g.get("sponsor", "")
        if not t and sp:
            t, note = "Statale", "Stato sponsor indicato da MISP Galaxy: " + sp
        if not t:
            t, note = "Cybercrime", "Classificazione di default: estorsione a scopo di lucro (non verificata)"
        out[n.lower()] = {"type": t, "note": note, "kind": g.get("kind", ""), "country": g.get("country", "")}
    return out

run("gattr", "Attributi gang", group_attrs, {})
run("geo", "Sedi vittime IT (OSM)", lambda: build_geo(data["it_victims"], old.get("geo") or {}), {})

if old.get("world"):
    data["world"] = old["world"]
else:
    run("world", "Mappa mondo", world, [])

if old.get("italy"):
    data["italy"] = old["italy"]
else:
    run("italy", "Regioni Italia", italy, [])

data["generated"] = now
data["status"] = status
tmp = OUT + ".tmp"
with open(tmp, "w", encoding="utf-8") as fh:
    json.dump(data, fh, ensure_ascii=False)
os.replace(tmp, OUT)
print("OK", [(s["feed"], s["ok"]) for s in status])
