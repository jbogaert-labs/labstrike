# =============================================================================
# backend/jsonveilig.py  -  JSON die altijd geldige JSON is (backlog Q1)
# =============================================================================
# WAT:   dumps(obj, **kw) = json.dumps, maar
#          - een float NaN of oneindig wordt null (Python schrijft anders `NaN` /
#            `Infinity`, wat geen JSON is: jq, JavaScript en PostgreSQL weigeren het);
#          - Decimal wordt een getal (of null als NaN/oneindig), datum/tijd ISO 8601,
#            set/tuple een lijst, bytes de hex-tekst; de rest str(...) zoals vroeger;
#          - allow_nan=False als vangnet: komt er toch een NaN door, dan een fout
#            i.p.v. een stil ongeldig bestand.
# WAAROM: de JSON-export, het archief en de logboek-export gaan naar klanten en
#        tools. Eén NaN (een kapotte score van buiten, zie P5/P9) maakte het hele
#        bestand onleesbaar voor een strikte parser.
# =============================================================================
from __future__ import annotations

import json
import math
from datetime import date, datetime, time
from decimal import Decimal


def _getal(x):
    """float of Decimal -> eindig getal, anders None."""
    if isinstance(x, Decimal):
        if not x.is_finite():
            return None
        return int(x) if x == x.to_integral_value() and x.as_tuple().exponent >= 0 else float(x)
    return x if math.isfinite(x) else None


def schoon(obj):
    """Recursieve kopie die json.dumps(allow_nan=False) altijd aankan."""
    if isinstance(obj, bool) or obj is None or isinstance(obj, (str, int)):
        return obj
    if isinstance(obj, (float, Decimal)):
        return _getal(obj)
    if isinstance(obj, dict):
        return {str(k): schoon(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [schoon(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted((schoon(v) for v in obj), key=lambda v: (str(type(v)), str(v)))
    if isinstance(obj, (datetime, date, time)):
        return obj.isoformat()
    if isinstance(obj, (bytes, bytearray, memoryview)):
        return bytes(obj).hex()
    return str(obj)


def dumps(obj, **kw) -> str:
    """json.dumps met schoon() vooraf en allow_nan=False (zie de kop)."""
    kw.setdefault("ensure_ascii", False)
    kw.pop("default", None)
    return json.dumps(schoon(obj), allow_nan=False, **kw)
