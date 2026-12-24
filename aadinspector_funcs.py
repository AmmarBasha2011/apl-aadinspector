"""مولّد تلقائياً — مكتبة aadinspector لـ APL.

مكتبة aadinspector للغة APL.

كل الأسماء وُلّدت آلياً من معرّفات الحزمة الحقيقية aadinspector، وتُرجم كل اسم إلى مسار
Python كامل. كل عنصر يشير إلى كائن Python حقيقي في الحزمة.
"""

import re

AADINSPECTOR_FUNCS = {
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_هاندلير": "aadinspector.b2c_jwt_inspector.JWKSHandler",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_هاندلير_جلب_جسون_فروم_هتب_ورل": "aadinspector.b2c_jwt_inspector.JWKSHandler.get_json_from_http_url",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_هاندلير_جلب_جوكس_مفاتيح": "aadinspector.b2c_jwt_inspector.JWKSHandler.get_jwks_keys",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_هاندلير_جلب_جوكس_وري": "aadinspector.b2c_jwt_inspector.JWKSHandler.get_jwks_uri",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_هاندلير_ضبط_اسم_من_بوليسي": "aadinspector.b2c_jwt_inspector.JWKSHandler.set_name_of_policy",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_هاندلير_ضبط_تينانت": "aadinspector.b2c_jwt_inspector.JWKSHandler.set_tenant",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWT_فاليداتور": "aadinspector.b2c_jwt_inspector.JWTValidator",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWT_فاليداتور_فاليدات": "aadinspector.b2c_jwt_inspector.JWTValidator.validate",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير": "aadinspector.b2c_jwt_inspector.PublicKeyHandler",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_جلب_بوبليك_مفتاح": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.get_public_key",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_جلب_جوك": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.get_jwk",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_جلب_جوكس_مفاتيح": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.get_jwks_keys",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_جلب_كيد": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.get_kid",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_ديكود_قيمة": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.decode_value",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_رسا_بيم_فروم_جوك": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.rsa_pem_from_jwk",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_ضبط_اسم_من_بوليسي": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.set_name_of_policy",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_ضبط_تينانت": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.set_tenant",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_بوبليك_مفتاح_هاندلير_ينسور_بايتات": "aadinspector.b2c_jwt_inspector.PublicKeyHandler.ensure_bytes",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_ينفاليد_اوثوريزاتيون_توكين": "aadinspector.b2c_jwt_inspector.InvalidAuthorizationToken",
}

AADINSPECTOR_CONSTS = {
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_JWKS_URI": "aadinspector.b2c_jwt_inspector.JWKS_URI",
    "ادينسبيكتور_ب_2_ك_جوت_ينسبيكتور_ديسكوفيري_يندبوينت": "aadinspector.b2c_jwt_inspector.DISCOVERY_ENDPOINT",
}

IMPORT_MODULES = ['aadinspector', 'aadinspector.b2c_jwt_inspector']
IMPORT_CHECK = r"(?<![\w.])(?:aadinspector)\."
IMPORT_STATEMENT = "import " + ", ".join(IMPORT_MODULES)

AADINSPECTOR_HELP = [
    "# aadinspector - مكتبة aadinspector للغة APL",
]

_AADINSPECTOR_TOKEN = re.compile(
    r"(?P<dot>\.)?"
    r"(?P<word>(?!\d)[\w\u064B-\u065F\u0670]+)"
    r"(?P<open>\s*\()?"
)

USER_NAMES = set()


def _aadinspector_replace(match):
    dot = match.group("dot")
    word = match.group("word")
    open_paren = match.group("open")
    if word in USER_NAMES:
        return match.group(0)
    if dot:
        return match.group(0)
    if word in AADINSPECTOR_CONSTS:
        return AADINSPECTOR_CONSTS[word]
    if word in AADINSPECTOR_FUNCS:
        return AADINSPECTOR_FUNCS[word] + (open_paren or "")
    return match.group(0)


def AADINSPECTOR_SUBSTITUTE(text):
    """يترجم كلمات المكتبة في نص واحد ويُرجع المترجم."""
    if not text:
        return text
    return _AADINSPECTOR_TOKEN.sub(_aadinspector_replace, text)
