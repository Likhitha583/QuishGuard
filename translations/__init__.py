from .en import STRINGS as EN
from .te import STRINGS as TE
from .hi import STRINGS as HI

TRANSLATIONS = {"en": EN, "te": TE, "hi": HI}


def t(language: str, key: str, default: str | None = None) -> str:
    lang = str(language or "en").lower()
    table = TRANSLATIONS.get(lang, EN)
    if key in table:
        return str(table[key])
    if default is not None:
        return default
    return str(EN.get(key, key))
