# =============================================================================
# backend/foutpagina.py  -  One layout for the sign-in, locked and error pages
# =============================================================================
# WHAT:  a small HTML page without a template, used by
#        auth.py, webbeveiliging.py and main._fout_html.
# WHY:   these pages also have to work when nobody is signed in or when something is
#        broken. The viewport line and 16 px fields keep them readable on a phone:
#        with a smaller font iOS zooms in on every field. Stylesheets and the logo are only
#        added when someone chose a theme or set an appearance; without them it still works.
# NOTE:  'titel' is plain text and escaped here. 'body' is HTML: the caller escapes every
#        value in it that is not our own text.
# =============================================================================
from html import escape

from fastapi.responses import HTMLResponse

# Every colour is a variable of web/static/thema.css with the page's own dark colour as the
# fallback, so the page looks the same when no stylesheet is loaded.
_HTML = """<!doctype html><html lang="{taal}" data-thema="{thema}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{titel}</title>{kop}<style>{schema}*{{box-sizing:border-box}}
body{{font:16px/1.5 system-ui,sans-serif;background:var(--pagina,#14171c);color:var(--tekst,#e6e6e6);
margin:0;overflow-wrap:break-word}}
main{{max-width:640px;margin:0 auto;padding:clamp(20px,8vh,60px) 16px}}
h1{{font-size:26px;line-height:1.25;margin:0 0 .67em}}a{{color:var(--link,#9ecbff)}}
.logo{{display:block;max-width:100%;max-height:64px;margin:0 0 16px}}.fout{{color:var(--rood-tekst,#ffb4ab)}}
code{{background:var(--knop,#262b35);padding:1px 6px;border-radius:5px;overflow-wrap:anywhere}}
input,select,button{{font:inherit;font-size:16px;min-height:44px}}
input:not([type=hidden]),select{{width:100%;max-width:360px;padding:8px 10px;background:var(--pagina,#0f1115);
color:var(--tekst,#e6e6e6);border:1px solid var(--grijs-rand,#4a5468);border-radius:6px}}
button,.knop{{padding:8px 18px;background:var(--accent,#2b5bd7);color:var(--accent-op,#fff);border:0;
border-radius:6px;font-weight:700;cursor:pointer}}.knop{{display:inline-block;text-decoration:none}}</style></head>
<body><main>{logo}<h1>{titel}</h1>{body}</main></body></html>"""


def pagina(titel: str, body: str, status: int, taal: str = "en") -> HTMLResponse:
    try:
        from . import uiterlijk
        thema, kop, logo = uiterlijk.losse_pagina()
    except Exception:      # the appearance may never be the reason an error page fails
        thema, kop, logo = "donker", "", ""
    return HTMLResponse(_HTML.format(
        titel=escape(titel), body=body, taal=escape(taal), thema=escape(thema), kop=kop,
        schema="" if kop else ":root{color-scheme:dark}",
        logo=f'<img class="logo" src="{escape(logo)}" alt="">' if logo else ""), status_code=status)


def niet_gevonden(request, reden: str) -> HTMLResponse:
    """404 for a page whose run or module does not exist. 'reden' is the Dutch key text
    (w.<reden> in web/locales)."""
    from . import i18n
    taal = i18n.taal_van(request)
    return pagina(i18n.t("fout.niet_gevonden.titel", taal),
                  f"<p>{escape(i18n.waarde(reden, taal))}</p>"
                  f"<p><a href='/'>{escape(i18n.t('fout.naar_dashboard', taal))}</a></p>", 404, taal)
