"""Words the Wallet's host matches on a page (round 06, Wallet W1): field kinds, buttons that buy,
save boxes and the browser's save bubbles.

Data only. Each entry is lowercase and NFC, and text is compared through normalized() and
mentions(). A Latin word matches only as a whole word, so "pay" is not in "payroll". Other scripts
match as a substring, since their words have no spaces. English and the ten UI languages
(bot_shell/ui/locales) are covered. The host decides with these; a page's words never do."""

from __future__ import annotations

import re
import unicodedata
from typing import Any


def normalized(text: str) -> str:
    return " ".join(unicodedata.normalize("NFC", text).casefold().split())


FIELD_WORDS: dict[str, tuple[str, ...]] = {
    "password": (
        "password",
        "passwort",
        "mot de passe",
        "contraseña",
        "contrasena",
        "senha",
        "palavra-passe",
        "пароль",
        "パスワード",
        "비밀번호",
        "密码",
        "كلمة المرور",
    ),
    "card_number": (
        "card number",
        "credit card number",
        "kartennummer",
        "kreditkartennummer",
        "numéro de carte",
        "numero de carte",
        "número de tarjeta",
        "número de la tarjeta",
        "número do cartão",
        "numero di carta",
        "номер карты",
        "カード番号",
        "卡号",
        "카드 번호",
        "رقم البطاقة",
    ),
    "card_expiry": (
        "expiry",
        "expiration",
        "expiration date",
        "ablauf",
        "gültig bis",
        "vencimiento",
        "fecha de caducidad",
        "validade",
        "data de validade",
        "scadenza",
        "data di scadenza",
        "срок действия",
        "有効期限",
        "有效期",
        "만료일",
        "تاريخ الانتهاء",
    ),
    "cvc": (
        "cvc",
        "cvv",
        "security code",
        "sicherheitscode",
        "code de sécurité",
        "código de seguridad",
        "código de segurança",
        "codice di sicurezza",
        "код безопасности",
        "セキュリティコード",
        "보안 코드",
        "安全码",
        "رمز الأمان",
    ),
    # Round 06, Wallet W4: the fields the model may name (design 2.1). A generic word such as
    # "address" is left out of the address lists, since it would match an email field too.
    "username": (
        "username",
        "user name",
        "user id",
        "login",
        "email",
        "e-mail",
        "email address",
        "e-mail address",
        "benutzername",
        "e-mail-adresse",
        "nutzername",
        "nom d'utilisateur",
        "identifiant",
        "adresse e-mail",
        "courriel",
        "usuario",
        "nombre de usuario",
        "correo electrónico",
        "correo",
        "nome de usuário",
        "usuário",
        "nome utente",
        "логин",
        "имя пользователя",
        "электронная почта",
        "ユーザー名",
        "メールアドレス",
        "用户名",
        "电子邮件",
        "邮箱",
        "사용자 이름",
        "이메일",
        "اسم المستخدم",
        "البريد الإلكتروني",
    ),
    "card_holder": (
        "name on card",
        "name on the card",
        "cardholder",
        "cardholder name",
        "card holder",
        "card holder name",
        "karteninhaber",
        "name auf der karte",
        "titulaire de la carte",
        "nom du titulaire",
        "titular de la tarjeta",
        "nombre del titular",
        "titular do cartão",
        "nome no cartão",
        "titolare della carta",
        "nome sulla carta",
        "カード名義",
        "名義人",
        "持卡人",
        "持卡人姓名",
        "카드 소유자",
        "카드 명의",
        "حامل البطاقة",
        "держатель карты",
        "имя на карте",
    ),
    "address_line1": (
        "street",
        "street address",
        "address line",
        "address line 1",
        "address 1",
        "address1",
        "street and number",
        "strasse",
        "hausnummer",
        "calle",
        "rue",
        "numéro et rue",
        "indirizzo",
        "endereço",
        "logradouro",
        "住所",
        "番地",
        "街道",
        "地址",
        "街道地址",
        "주소",
        "도로명",
        "عنوان",
        "улица",
    ),
    "address_city": (
        "city",
        "town",
        "ort",
        "stadt",
        "ville",
        "ciudad",
        "localidad",
        "città",
        "cidade",
        "localidade",
        "市区町村",
        "城市",
        "市",
        "도시",
        "مدينة",
        "город",
        "miasto",
    ),
    "address_postal": (
        "postal code",
        "postcode",
        "post code",
        "zip",
        "zip code",
        "postal",
        "postleitzahl",
        "plz",
        "code postal",
        "código postal",
        "cep",
        "cap",
        "codice postale",
        "郵便番号",
        "邮政编码",
        "邮编",
        "우편번호",
        "رمز بريدي",
        "почтовый индекс",
    ),
    "address_country": (
        "country",
        "country/region",
        "country or region",
        "land",
        "pays",
        "país",
        "paese",
        "nation",
        "国",
        "国・地域",
        "国/地域",
        "国家",
        "나라",
        "국가",
        "بلد",
        "страна",
    ),
    "address_phone": (
        "phone",
        "phone number",
        "telephone",
        "mobile",
        "mobile number",
        "telefon",
        "telefonnummer",
        "handynummer",
        "téléphone",
        "numéro de téléphone",
        "teléfono",
        "número de teléfono",
        "telefono",
        "telefone",
        "телефон",
        "電話",
        "電話番号",
        "电话",
        "手机",
        "电话号码",
        "전화",
        "휴대폰",
        "هاتف",
        "رقم الهاتف",
    ),
    "address_email": (
        "email",
        "e-mail",
        "email address",
        "e-mail address",
        "e-mail-adresse",
        "adresse e-mail",
        "courriel",
        "correo electrónico",
        "correo",
        "endereço de e-mail",
        "электронная почта",
        "メールアドレス",
        "电子邮件",
        "邮箱",
        "이메일",
        "البريد الإلكتروني",
    ),
}

# Buttons that may spend money: a press or an Enter that could submit one needs a purchase approval.
PAY_WORDS: tuple[str, ...] = (
    "pay",
    "pay now",
    "buy",
    "buy now",
    "checkout",
    "place order",
    "order now",
    "complete purchase",
    "purchase",
    "subscribe",
    "zahlen",
    "bezahlen",
    "jetzt kaufen",
    "kaufen",
    "zahlungspflichtig bestellen",
    "bestellen",
    "payer",
    "acheter",
    "commander",
    "pagar",
    "comprar",
    "realizar pedido",
    "finalizar compra",
    "pagamento",
    "comprar agora",
    "pagar agora",
    "paga ora",
    "acquista",
    "ordina ora",
    "оплатить",
    "купить",
    "оформить заказ",
    "оплата",
    "支払う",
    "購入する",
    "注文する",
    "支払い",
    "支付",
    "购买",
    "立即购买",
    "下单",
    "付款",
    "결제",
    "구매",
    "주문하기",
    "결제하기",
    "ادفع",
    "شراء",
    "إتمام الشراء",
    "تأكيد الطلب",
    # CULOGIN/CUPAY (1.1.59): the final press of a checkout is named many ways. A press that
    # confirms, completes or subscribes buys as much as "Place order": it takes the purchase card.
    "place your order",
    "submit order",
    "submit payment",
    "confirm",
    "confirm order",
    "confirm purchase",
    "confirm payment",
    "complete",
    "complete order",
    "complete payment",
    "subscribe now",
    "start subscription",
    "start free trial",
    "bestellung bestätigen",
    "jetzt bezahlen",
    "bestellung abschliessen",
    "abonnieren",
    "confirmer la commande",
    "valider la commande",
    "finaliser la commande",
    "payer maintenant",
    "s'abonner",
    "confirmar pedido",
    "confirmar compra",
    "confirmar pago",
    "finalizar pedido",
    "suscribirse",
    "conferma ordine",
    "completa ordine",
    "abbonati",
    "assinar",
    "подтвердить заказ",
    "оплатить заказ",
    "注文を確定する",
    "購入を確定する",
    "确认订单",
    "确认支付",
    "提交订单",
    "立即支付",
    "订阅",
    "주문 확정",
    "구독하기",
)

# CULOGIN (1.1.59): a bank's check on a card payment (3-D Secure) names itself in the page's text.
# Only a one-time code box on such a page is the bank's: the person types it (person_steps).
BANK_CHECK_WORDS: tuple[str, ...] = (
    "3-d secure",
    "3d secure",
    "3-d-secure",
    "3ds",
    "verified by visa",
    "mastercard securecode",
    "securecode",
    "authenticate your payment",
    "authorise this payment",
    "authorize this payment",
    "bank authentication",
    "code your bank sent",
    "code from your bank",
    "3dセキュア",
    "3d 보안",
    "3d 安全",
)

# Boxes a page may tick to keep you signed in or to keep a card. The host unticks them before a
# submit, and the model may never tick one on.
SAVE_WORDS: tuple[str, ...] = (
    "save",
    "save card",
    "save password",
    "save payment",
    "remember me",
    "remember",
    "keep me signed in",
    "stay signed in",
    "speichern",
    "merken",
    "angemeldet bleiben",
    "eingeloggt bleiben",
    "enregistrer",
    "se souvenir de moi",
    "rester connecté",
    "guardar",
    "recordarme",
    "mantener la sesión iniciada",
    "salvar",
    "salvar cartão",
    "lembrar de mim",
    "manter conectado",
    "salva",
    "ricordami",
    "запомнить",
    "сохранить",
    "оставаться в системе",
    "保存",
    "ログイン状態を保持",
    "記憶する",
    "记住我",
    "保持登录",
    "저장",
    "로그인 상태 유지",
    "حفظ",
    "تذكرني",
)

# The save bubble's buttons. Foldmate presses only the first group, never the second.
BUBBLE_DISMISS: tuple[str, ...] = (
    "not now",
    "close",
    "nicht jetzt",
    "pas maintenant",
    "fermer",
    "ahora no",
    "cerrar",
    "agora não",
    "fechar",
    "non ora",
    "chiudi",
    "не сейчас",
    "закрыть",
    "今はしない",
    "閉じる",
    "以后再说",
    "关闭",
    "나중에",
    "닫기",
    "ليس الآن",
    "إغلاق",
)
# The bubble's one press Foldmate makes: "Not now" and its translations, by exact name (round 06,
# Wallet W6). The close control is not pressed: "Close" is also a browser tab's own button.
BUBBLE_LATER: tuple[str, ...] = (
    "not now",
    "nicht jetzt",
    "pas maintenant",
    "ahora no",
    "agora não",
    "non ora",
    "не сейчас",
    "今はしない",
    "以后再说",
    "나중에",
    "ليس الآن",
)
BUBBLE_SAVE: tuple[str, ...] = (
    "save password",
    "save card",
    "update password",
    "save payment",
    "never",
    "speichern",
    "enregistrer",
    "guardar",
    "salvar",
    "salva",
    "сохранить",
    "保存",
    "저장",
    "حفظ",
)


# Round 06, WALLETTOTP: a one-time code box (a sign-in page's code field, not a password). A field
# name that names a code for a sign-in step, in English and the ten UI languages. A bare "code" counts
# only when no word of CODE_FIELD_NOT is in the name: "Postal code", "Promo code" and a card's
# "Security code" (the CVC, never stored) are not one-time codes.
CODE_FIELD_WORDS: tuple[str, ...] = (
    "otp",
    "2fa",
    "totp",
    "mfa",
    "one-time",
    "one time",
    "two-factor",
    "two factor",
    "2-step",
    "two-step",
    "verification",
    "verification code",
    "authenticator",
    "authentication",
    "authentication code",
    "token",
    "passcode",
    "code",
    "code de vérification",
    "code de confirmation",
    "code à usage unique",
    "double authentification",
    "código de verificación",
    "código de confirmación",
    "código de un solo uso",
    "autenticación de dos factores",
    "codice di verifica",
    "codice di conferma",
    "codice monouso",
    "código de verificação",
    "código de confirmação",
    "código único",
    "bestätigungscode",
    "verifizierungscode",
    "einmalcode",
    "zwei-faktor",
    "код подтверждения",
    "одноразовый код",
    "двухфакторн",
    "確認コード",
    "認証コード",
    "ワンタイムパスワード",
    "二段階認証",
    "인증 코드",
    "인증번호",
    "일회용 코드",
    "验证码",
    "驗證碼",
    "动态码",
    "一次性密码",
    "两步验证",
    "رمز التحقق",
    "رمز المصادقة",
    "رمز لمرة واحدة",
)
CODE_FIELD_NOT: tuple[str, ...] = (
    "postal",
    "postcode",
    "zip",
    "promo",
    "promotion",
    "coupon",
    "voucher",
    "discount",
    "gift",
    "referral",
    "invite",
    "country",
    "security code",
    "cvc",
    "cvv",
    "card",
    "search",
    "product",
    "serial",
    "license",
    "licence",
    "activation",
    "reservation",
    "tracking",
    "code postal",
    "codice postale",
    "código postal",
    "postleitzahl",
)


# CULOGIN2 (1.1.60): the words that name a ONE-TIME code and nothing else. CODE_FIELD_WORDS also has "code",
# "verification" and 验证码, which a CAPTCHA's answer box may be named too; these never are.
STRONG_CODE_WORDS: tuple[str, ...] = (
    "otp",
    "2fa",
    "totp",
    "mfa",
    "one-time",
    "one time",
    "two-factor",
    "two factor",
    "2-step",
    "two-step",
    "authenticator",
    "passcode",
    "code à usage unique",
    "double authentification",
    "código de un solo uso",
    "autenticación de dos factores",
    "codice monouso",
    "código único",
    "einmalcode",
    "zwei-faktor",
    "одноразовый код",
    "двухфакторн",
    "ワンタイムパスワード",
    "二段階認証",
    "일회용 코드",
    "动态码",
    "一次性密码",
    "两步验证",
    "رمز لمرة واحدة",
    "sms",
)


def is_strong_code_field(name: str) -> bool:
    """Whether a text field's name asks for a one-time code in words no CAPTCHA uses (STRONG_CODE_WORDS)."""
    return isinstance(name, str) and not mentions(CODE_FIELD_NOT, name) and mentions(STRONG_CODE_WORDS, name)


# CULOGIN3 (1.1.60): a sign-in page that says its code was sent by email or by text message. The Wallet's
# authenticator code is the wrong one there (a real site rejects it, and a retry may lock the account).
EMAILED_CODE_WORDS: tuple[str, ...] = (
    "emailed",
    "we sent an email",
    "an email with a",
    "email with a code",
    "email with a verification code",
    "sent to your email",
    "sent a code to your email",
    "check your email",
    "check your inbox",
    "code we emailed",
    "code we sent to your email",
    "e-mail mit einem code",
    "per e-mail gesendet",
    "envoyé par e-mail",
    "enviado a tu correo",
    "inviato via email",
)
TEXTED_CODE_WORDS: tuple[str, ...] = (
    "texted",
    "text message",
    "sms",
    "sent to your phone",
    "sent a code to your phone",
    "code we texted",
    "per sms",
    "par sms",
    "por sms",
)
# A page that also names an authenticator app takes that code too ("from your authenticator app or the code
# we emailed"): there the Wallet's code is not refused.
AUTHENTICATOR_WORDS: tuple[str, ...] = ("authenticator", "authentication app", "totp")


def sent_code_page(elements: list[dict[str, Any]]) -> str | None:
    """CULOGIN3: "email" or "text" when a look's page text (the names of its elements other than text boxes:
    a typed value is not the page's words) says the code was sent that way and names no authenticator app;
    None otherwise."""
    names = [
        str(item.get("name") or "")
        for item in elements
        if isinstance(item, dict) and item.get("role") not in {"Edit", "ComboBox"}
    ]
    if any(mentions(AUTHENTICATOR_WORDS, name) for name in names):
        return None
    if any(mentions(EMAILED_CODE_WORDS, name) for name in names):
        return "email"
    if any(mentions(TEXTED_CODE_WORDS, name) for name in names):
        return "text"
    return None


# WRONGPW (1.1.60): a sign-in page saying what was entered was refused. A Wallet password the site refused once is
# never typed again (a site locks the account after a few), and a code refused twice is the person's.
WRONG_PASSWORD_WORDS: tuple[str, ...] = (
    "wrong password",
    "incorrect password",
    "password is incorrect",
    "password was incorrect",
    "password you entered is incorrect",
    "password is wrong",
    "invalid password",
    "password doesn't match",
    "password does not match",
    "couldn't sign you in",
    "could not sign you in",
    "falsches passwort",
    "passwort ist falsch",
    "mot de passe incorrect",
    "contraseña incorrecta",
    "password errata",
    "senha incorreta",
    "неверный пароль",
    "パスワードが正しくありません",
    "密码错误",
    "비밀번호가 올바르지",
)
WRONG_CODE_WORDS: tuple[str, ...] = (
    "wrong code",
    "incorrect code",
    "code is incorrect",
    "code was incorrect",
    "code is invalid",
    "invalid code",
    "code didn't work",
    "code has expired",
    "code expired",
    "code is wrong",
    "falscher code",
    "code incorrect",
    "código incorrecto",
)


def page_says(elements: list[dict[str, Any]], words: tuple[str, ...]) -> bool:
    """Whether a look's page text (names of its elements other than text boxes) has one of the words."""
    return any(
        isinstance(item, dict)
        and item.get("role") not in {"Edit", "ComboBox"}
        and mentions(words, str(item.get("name") or ""))
        for item in elements
    )


def is_code_field(name: str) -> bool:
    """Whether a text field's name asks for a one-time code (see CODE_FIELD_WORDS). The name is the
    field's own accessible name; a name that is not text, or is empty, is not one."""
    if not isinstance(name, str):
        return False
    if mentions(CODE_FIELD_NOT, name):
        return False
    return mentions(CODE_FIELD_WORDS, name)


def _whole_word(word: str) -> bool:
    return word[0].isascii() and word[0].isalnum() and word[-1].isascii() and word[-1].isalnum()


def mentions(words: tuple[str, ...], text: str) -> bool:
    """True when the text contains any of the words (whole words for Latin ones)."""
    haystack = normalized(text)
    if not haystack:
        return False
    for word in words:
        if _whole_word(word):
            if re.search(rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])", haystack):
                return True
        elif word in haystack:
            return True
    return False


# CULOGIN (1.1.59): a cookie banner's accept-all control. Foldmate declines the non-essential cookies by
# default, so it never presses these: it presses the decline control, or hands the banner over. Only the
# words of accepting every cookie; a bare "Accept" (it may accept terms) is not in the list.
CONSENT_ACCEPT_WORDS: tuple[str, ...] = (
    "accept all",
    "accept all cookies",
    "accept cookies",
    "allow all",
    "allow all cookies",
    "allow all cookies and continue",
    "accept all and continue",
    "i accept all cookies",
    "alle akzeptieren",
    "alle cookies akzeptieren",
    "tout accepter",
    "tout accepter les cookies",
    "aceptar todo",
    "aceptar todas las cookies",
    "accetta tutto",
    "accetta tutti i cookie",
    "aceitar tudo",
    "aceitar todos os cookies",
    "принять все",
    "すべて受け入れる",
    "모두 수락",
    "全部接受",
    "接受所有",
    "قبول الكل",
)


def is_consent_accept(label: Any) -> bool:
    """Whether a control's name accepts every cookie (CONSENT_ACCEPT_WORDS)."""
    return isinstance(label, str) and mentions(CONSENT_ACCEPT_WORDS, label)
