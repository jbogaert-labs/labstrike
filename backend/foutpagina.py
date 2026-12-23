# =============================================================================
# backend/foutpagina.py  -  One layout for the sign-in, locked and error pages
# =============================================================================
# WHAT:  a small self-contained HTML page (no template, no static files), used by
#        auth.py, webbeveiliging.py and main._fout_html.
# WHY:   these pages also have to work when nobody is signed in or when something is
#        broken. The viewport line and 16 px fields keep them readable on a phone:
#        with a smaller font iOS zooms in on every field.
# NOTE:  'titel' is plain text and escaped here. 'body' is HTML: the caller escapes every
#        value in it that is not our own text.
# =============================================================================
from html import escape

from fastapi.responses import HTMLResponse

_HTML = """<!doctype html><html lang="{taal}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{titel}</title><style>:root{{color-scheme:dark}}*{{box-sizing:border-box}}
body{{font:16px/1.5 system-ui,sans-serif;background:#14171c;color:#e6e6e6;max-width:640px;
margin:clamp(20px,8vh,60px) auto;padding:0 16px;overflow-wrap:break-word}}
h1{{font-size:26px;line-height:1.25}}a{{color:#9ecbff}}
code{{background:#262b35;padding:1px 6px;border-radius:5px;overflow-wrap:anywhere}}
input,select,button{{font:inherit;font-size:16px;min-height:44px}}
input:not([type=hidden]),select{{width:100%;max-width:360px;padding:8px 10px;background:#0f1115;
color:#e6e6e6;border:1px solid #4a5468;border-radius:6px}}
button{{padding:8px 18px;background:#2b5bd7;color:#fff;border:0;border-radius:6px;
font-weight:700;cursor:pointer}}</style></head>
<body><h1>{titel}</h1>{body}</body></html>"""


def pagina(titel: str, body: str, status: int, taal: str = "en") -> HTMLResponse:
    return HTMLResponse(_HTML.format(titel=escape(titel), body=body, taal=escape(taal)), status_code=status)
